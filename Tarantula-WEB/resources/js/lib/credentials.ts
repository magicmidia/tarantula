// Credenciais (03-T9): só apresentação e forma do formulário. O SERVER cifra, valida cada segredo por tipo e decide a
// validade; a WEB nunca recebe o segredo de volta (somente-escrita). Funções puras (o teste Node as executa; só sintaxe
// apagável).
import type { Tone } from './labels';

export type CredentialType = 'ssh_password' | 'ssh_key' | 'telnet_password' | 'snmp_v2c' | 'snmp_v3' | 'https_token' | 'https_basic';
/** Finalidade do perfil, fixa na criação: `asset` (ligado a dispositivos, entregue ao AGENT) ou `git_export` (chave/token de um destino Git, 03-T17). */
export type CredentialPurpose = 'asset' | 'git_export';
export type Credential = {
  id: string; organization_id: string; name: string; type: CredentialType; purpose?: CredentialPurpose; description: string | null; username: string | null;
  expires_at_unix_seconds: number | null; state: 'active' | 'expired'; revision: number; secret_revision: number;
  created_at_unix_seconds: number; updated_at_unix_seconds: number;
};
export type AssetCredential = {
  asset_id: string; credential_id: string; priority: number; revision: number; name: string; type: CredentialType;
  state: 'active' | 'expired'; expires_at_unix_seconds: number | null;
};
/** `rotateHint` troca a dica na rotação (o campo em branco não apaga o valor atual). */
export type SecretField = { key: string; label: string; multiline?: boolean; required: boolean; hint?: string; rotateHint?: string };
export type TypeRule = { label: string; username: 'required' | 'optional' | 'absent'; usernameLabel: string; secret: SecretField[] };

// Opcional nos tipos com login em CLI (SSH senha/chave, Telnet): o SERVER o cifra e entrega ao AGENT com a credencial.
const ENABLE_SECRET: SecretField = { key: 'enable_secret', label: 'Senha de elevação (enable)', required: false, hint: 'Opcional. Só para equipamento que pede `enable` depois do login (ex.: Cisco IOS).', rotateHint: 'Em branco: mantém a senha de elevação atual.' };

// Membros de `secret` por tipo e regra do identificador não secreto: admin.openapi.yaml (CredentialSecretInput/createCredential).
export const CREDENTIAL_TYPES: Record<CredentialType, TypeRule> = {
  ssh_password: { label: 'SSH · senha', username: 'required', usernameLabel: 'Usuário', secret: [{ key: 'password', label: 'Senha', required: true }, ENABLE_SECRET] },
  ssh_key: {
    label: 'SSH · chave privada', username: 'required', usernameLabel: 'Usuário',
    secret: [
      { key: 'private_key', label: 'Chave privada', multiline: true, required: true, hint: 'Texto PEM ou OpenSSH, até 16 KiB.' },
      { key: 'passphrase', label: 'Frase-senha da chave', required: false, hint: 'Só se a chave for protegida.' },
      ENABLE_SECRET,
    ],
  },
  telnet_password: { label: 'Telnet · senha', username: 'optional', usernameLabel: 'Usuário (opcional)', secret: [{ key: 'password', label: 'Senha', required: true }, ENABLE_SECRET] },
  snmp_v2c: { label: 'SNMP v2c · comunidade', username: 'absent', usernameLabel: '', secret: [{ key: 'community', label: 'Comunidade', required: true }] },
  snmp_v3: {
    label: 'SNMP v3', username: 'required', usernameLabel: 'Nome de segurança',
    secret: [
      { key: 'auth_password', label: 'Senha de autenticação', required: false },
      { key: 'priv_password', label: 'Senha de privacidade', required: false, hint: 'Só com a senha de autenticação.' },
    ],
  },
  https_token: { label: 'REST · token', username: 'absent', usernameLabel: '', secret: [{ key: 'token', label: 'Token', multiline: true, required: true, hint: 'Até 4 KiB.' }] },
  https_basic: { label: 'REST · usuário e senha', username: 'required', usernameLabel: 'Usuário', secret: [{ key: 'password', label: 'Senha', required: true }] },
};
export const CREDENTIAL_TYPE_ORDER = Object.keys(CREDENTIAL_TYPES) as CredentialType[];

export const PURPOSES: Record<CredentialPurpose, { label: string; hint: string }> = {
  asset: { label: 'Dispositivos', hint: 'Vinculado a dispositivos e entregue ao AGENT para coletar e operar.' },
  git_export: { label: 'Exportação Git', hint: 'Só a chave ou o token de um destino de exportação Git. Não se vincula a dispositivos nem vai ao AGENT.' },
};
/** Tipos que o SERVER aceita para um destino Git (03-T17): chave SSH (sem frase-senha) para ssh://, token ou usuário e senha para https://. */
const GIT_EXPORT_TYPES: CredentialType[] = ['ssh_key', 'https_token', 'https_basic'];

export function typesFor(purpose: CredentialPurpose): CredentialType[] {
  return purpose === 'git_export' ? GIT_EXPORT_TYPES : CREDENTIAL_TYPE_ORDER;
}

/** Sem `purpose` (SERVER antigo) o perfil vale como de dispositivo, como a API define o padrão. */
export function purposeOf(credential: Pick<Credential, 'purpose'>): CredentialPurpose {
  return credential.purpose === 'git_export' ? 'git_export' : 'asset';
}

/** Perfis que um destino Git pode usar para o transporte da URL: ssh = chave; https = token ou usuário e senha. Só `git_export`, ativos (não expirados). */
export function gitProfilesFor(list: (Pick<Credential, 'purpose' | 'type' | 'state'> & { id: string })[], scheme: 'ssh' | 'https' | ''): typeof list {
  const types: CredentialType[] = scheme === 'ssh' ? ['ssh_key'] : scheme === 'https' ? ['https_token', 'https_basic'] : GIT_EXPORT_TYPES;
  return list.filter((credential) => purposeOf(credential) === 'git_export' && credential.state === 'active' && types.includes(credential.type));
}

export const EXPIRING_SOON_SECONDS = 7 * 86400; // "vencem em 7 dias" do mockup

export function typeLabel(type: string): string {
  return CREDENTIAL_TYPES[type as CredentialType]?.label ?? type;
}

/** O que a API aceita em `secret`: só os membros do tipo que foram preenchidos (o SERVER recusa o que sobra). */
export function secretPayload(type: CredentialType, values: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const field of CREDENTIAL_TYPES[type].secret) {
    const value = values[field.key];
    if (typeof value === 'string' && value !== '') out[field.key] = value;
  }
  return out;
}

/** Membros obrigatórios em branco (rótulos), para avisar antes de enviar. No SNMP v3 as duas senhas são opcionais, mas a de privacidade pede a de autenticação. */
export function missingSecret(type: CredentialType, values: Record<string, string>): string[] {
  const filled = secretPayload(type, values);
  const missing = CREDENTIAL_TYPES[type].secret.filter((field) => field.required && !(field.key in filled)).map((field) => field.label);
  if (type === 'snmp_v3' && 'priv_password' in filled && !('auth_password' in filled)) missing.push('Senha de autenticação (a de privacidade só vale com ela)');
  return missing;
}

/** Instante do campo `datetime-local` (horário do navegador) em segundos Unix; vazio ou inválido = sem expiração. */
export function localInputToUnix(value: string): number | null {
  if (!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/.test(value)) return null;
  const ms = new Date(value).getTime();
  return Number.isNaN(ms) ? null : Math.floor(ms / 1000);
}

export function unixToLocalInput(seconds: number | null | undefined): string {
  if (seconds == null) return '';
  const d = new Date(seconds * 1000);
  const p = (n: number) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

/** Estado de validade para o selo: expirada (o SERVER decide `state`), vence em até 7 dias, ativa, sem expiração. */
export function expiryBadge(credential: Pick<Credential, 'state' | 'expires_at_unix_seconds'>, nowSeconds: number): { label: string; tone: Tone } {
  if (credential.state === 'expired') return { label: 'Expirada', tone: 'err' };
  const at = credential.expires_at_unix_seconds;
  if (at == null) return { label: 'Sem expiração', tone: 'neutral' };
  const left = at - nowSeconds;
  if (left <= EXPIRING_SOON_SECONDS) return { label: left < 86400 ? 'Vence hoje' : `Vence em ${Math.ceil(left / 86400)} d`, tone: 'warn' };
  return { label: 'Ativa', tone: 'ok' };
}

export function summarizeExpiry(list: Pick<Credential, 'state' | 'expires_at_unix_seconds'>[], nowSeconds: number): { expired: number; soon: number } {
  let expired = 0;
  let soon = 0;
  for (const item of list) {
    if (item.state === 'expired') expired += 1;
    else if (item.expires_at_unix_seconds != null && item.expires_at_unix_seconds - nowSeconds <= EXPIRING_SOON_SECONDS) soon += 1;
  }
  return { expired, soon };
}

/** Próxima prioridade livre ao vincular (1 é tentada primeiro; até 100). */
export function nextPriority(links: Pick<AssetCredential, 'priority'>[]): number {
  return Math.min(100, links.reduce((max, link) => Math.max(max, link.priority), 0) + 1);
}
