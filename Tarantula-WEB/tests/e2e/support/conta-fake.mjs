// Escritas de ensaio do SERVER falso para os E2E de prova fresca (07-T18/T21): modo manutenção, segundo fator obrigatório da organização e o
// segundo fator da PRÓPRIA conta. Ferramenta de teste; NÃO é a regra do SERVER (essa é do Rust): só o bastante para a UI percorrer 200/403/412
// com o estado em memória, a revisão (If-Match) e a prova que serve ao fator da conta (código com ele ligado, senha com ele desligado).
import { createHmac } from 'node:crypto';

export const CODE = '123456'; // código TOTP fixo de ensaio (login, manutenção, política); só ligar o fator confere o código do segredo novo
export const PASSWORD = 'senha-de-ensaio';
const ORG = 'org-e2e';

const fresh = () => ({
  mfa: true, // segundo fator da conta "admin"
  maintenance: { enabled: false, revision: 1, updated_at: 1_777_000_000, updated_by: null },
  policy: { required: false, revision: 1, members_without_factor: 2 },
});
export const state = fresh();
export const reset = () => Object.assign(state, fresh());

const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
/** RFC 6238 (SHA-1, 30 s, 6 dígitos) do segredo Base32; o teste usa a mesma função para provar o autenticador novo. */
export function totp(secret, atSeconds = Date.now() / 1000) {
  let bits = '';
  for (const ch of secret) bits += BASE32.indexOf(ch).toString(2).padStart(5, '0');
  const key = Buffer.from(bits.match(/.{8}/g).map((byte) => parseInt(byte, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(atSeconds / 30)));
  const mac = createHmac('sha1', key).update(counter).digest();
  const offset = mac[19] & 0xf;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}
const secretProves = (secret, code) => [-30, 0, 30].some((skew) => totp(secret, Date.now() / 1000 + skew) === code);

const proven = (body, mfaOn) => (mfaOn ? body.totp_code === CODE && body.current_password === undefined : body.current_password === PASSWORD && body.totp_code === undefined);

/** Escritas e leituras com estado. Devolve [status, corpo, cabeçalhos?] ou null quando a rota não é daqui. `admin` = a sessão é do administrador de ensaio. */
export function contaRest(method, path, admin, headers, raw) {
  const body = (() => { try { return JSON.parse(raw || '{}'); } catch { return {}; } })();
  const revisionOk = (current) => headers['if-match'] === `"${current}"`;

  if (path === '/__ensaio/reset' && method === 'POST') { reset(); return [200, {}]; }
  // Outra pessoa muda o estado entre a leitura e o envio: a revisão avança sem a tela saber.
  if (path === '/__ensaio/bump-maintenance' && method === 'POST') { state.maintenance.revision += 1; return [200, {}]; }
  if (path === '/__ensaio/mfa-off' && method === 'POST') { state.mfa = false; return [200, {}]; } // conta que já está sem o segundo fator
  if (path === '/__ensaio/bump-policy' && method === 'POST') { state.policy.revision += 1; return [200, {}]; }

  if (path === '/api/v1/maintenance') {
    if (method === 'GET') return [200, { enabled: state.maintenance.enabled, retry_after_seconds: 30, min_agent_protocol_minor: 0, server_protocol_minor: 1, revision: state.maintenance.revision, updated_at_unix_seconds: state.maintenance.updated_at, updated_by: state.maintenance.updated_by }];
    if (method === 'PATCH') {
      if (!admin) return [403, { code: 'forbidden' }];
      if (!proven(body, state.mfa)) return [403, { code: 'reauthentication_failed' }];
      if (!revisionOk(state.maintenance.revision)) return [412, { code: 'precondition_failed' }];
      if (typeof body.enabled !== 'boolean' || body.confirmation !== (body.enabled ? 'LIGAR' : 'DESLIGAR')) return [400, { code: 'validation_failed' }];
      Object.assign(state.maintenance, { enabled: body.enabled, revision: state.maintenance.revision + 1, updated_at: Math.floor(Date.now() / 1000), updated_by: 'admin' });
      return contaRest('GET', path, admin, headers, '');
    }
  }

  if (path === `/api/v1/organizations/${ORG}/second-factor-policy`) {
    if (method === 'GET') return [200, state.policy];
    if (method === 'PATCH') {
      if (!admin) return [403, { code: 'forbidden' }];
      if (body.required === true && !state.mfa) return [403, { code: 'mfa_required' }]; // a senha não vale para ligar
      if (!proven(body, state.mfa)) return [403, { code: 'reauthentication_failed' }];
      if (!revisionOk(state.policy.revision)) return [412, { code: 'precondition_failed' }];
      if (typeof body.required !== 'boolean') return [400, { code: 'validation_failed' }];
      Object.assign(state.policy, { required: body.required, revision: state.policy.revision + 1 });
      return [200, state.policy];
    }
  }

  // Segundo fator da própria conta (só o administrador de ensaio muda); a prova errada é 401 `factor_rotation_unauthorized`, como no SERVER real.
  if (method === 'POST' && admin && path === '/api/v1/auth/mfa/disable') {
    if (!state.mfa) return [409, { code: 'conflict' }];
    if (body.current_password !== PASSWORD || body.totp !== CODE) return [401, { code: 'factor_rotation_unauthorized' }];
    state.mfa = false;
    return [200, {}];
  }
  if (method === 'POST' && admin && path === '/api/v1/auth/mfa/enable') {
    if (state.mfa) return [409, { code: 'conflict' }];
    if (!/^[A-Z2-7]{32}$/.test(body.new_secret_base32 ?? '')) return [400, { code: 'validation_failed' }];
    if (body.current_password !== PASSWORD || !secretProves(body.new_secret_base32, body.new_totp)) return [401, { code: 'factor_rotation_unauthorized' }];
    state.mfa = true;
    return [200, {}];
  }
  return null;
}
