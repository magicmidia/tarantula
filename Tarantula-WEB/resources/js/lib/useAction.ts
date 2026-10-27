import { computed } from 'vue';
import { useForm } from '@inertiajs/vue3';
import { forgetIdempotencyKey, idempotencyKey } from './idempotency';

type Verb = 'post' | 'put' | 'patch' | 'delete';

// Uma operação ao SERVER por uma visita Inertia, com Idempotency-Key derivada do CONTEÚDO (lib/idempotency.ts): repetir depois
// de um resultado incerto reaproveita a chave e não duplica; conteúdo novo gera chave nova. `scope` identifica a operação (inclua
// o alvo). O erro da operação volta em `errors[<chave do controlador>]`; a chave só é esquecida depois do sucesso.
export function useAction(scope: string) {
  const form = useForm({});
  const errors = computed(() => form.errors as Record<string, string>);

  async function run(verb: Verb, url: string, data: Record<string, unknown>, onDone?: () => void) {
    const key = await idempotencyKey(scope, data);
    form.transform(() => ({ ...data, idempotency_key: key }))[verb](url, {
      preserveScroll: true,
      onSuccess: () => { forgetIdempotencyKey(scope); onDone?.(); },
    });
  }

  return { form, errors, run };
}
