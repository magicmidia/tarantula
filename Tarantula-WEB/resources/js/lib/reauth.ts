// DEC-139 (07-T19b): a prova fresca de uma operação sensível segue o segundo fator da conta. Com ele LIGADO é o código TOTP
// (`totp_code`); com ele DESLIGADO é a senha atual (`current_password`). O SERVER decide (a senha nunca vale com o fator ligado,
// o código nunca vale com ele desligado); a WEB só pergunta o que serve e leva o que foi digitado, uma vez, no corpo da chamada.
import { computed } from 'vue';
import { usePage } from '@inertiajs/vue3';

/** `shell.mfaEnabled` espelha o que o SERVER disse no login (e a tela de Segurança atualiza); ausente vale "ligado". */
export function useFactorOn() {
  const page = usePage<{ shell?: { mfaEnabled?: boolean } | null }>();
  return computed(() => page.props.shell?.mfaEnabled !== false);
}

/** A prova digitada no corpo certo (vazia = nada vai). */
export function reauthBody(factorOn: boolean, value: string): Record<string, string> {
  if (value === '') return {};
  return factorOn ? { totp_code: value } : { current_password: value };
}

/** Só a forma; quem julga é o SERVER. */
export function reauthValid(factorOn: boolean, value: string): boolean {
  return factorOn ? /^[0-9]{6}$/.test(value) : value.length > 0 && value.length <= 1024;
}

export const reauthLabel = (factorOn: boolean, totpLabel = 'Código do autenticador'): string => (factorOn ? totpLabel : 'Senha atual');

export const reauthIssue = (factorOn: boolean): string => (factorOn ? 'Digite o código de 6 dígitos do autenticador.' : 'Digite a sua senha atual.');
