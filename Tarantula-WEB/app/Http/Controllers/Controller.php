<?php

namespace App\Http\Controllers;

use Illuminate\Http\Client\Response as ServerResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Inertia\Inertia;

abstract class Controller
{
    /**
     * Idempotency-Key aceita pela WEB: ASCII imprimível sem espaço, 8 a 128 caracteres (seguro como cabeçalho HTTP).
     * Valor fora disso nem chega ao SERVER.
     *
     * @return array<int,string>
     */
    protected static function idempotencyKeyRules(bool $required = true): array
    {
        return [$required ? 'required' : 'nullable', 'string', 'regex:/^[\x21-\x7E]{8,128}$/D'];
    }

    /** Mensagem por código curto do membro `errors` do SERVER (pt-BR); código novo cai em "Valor inválido.". */
    private const FIELD_MESSAGES = [
        'required' => 'Campo obrigatório.',
        'too_long' => 'Valor longo demais.',
        'too_large' => 'Valor grande demais.',
        'too_many' => 'Itens demais.',
        'invalid_format' => 'Formato inválido.',
        'invalid_value' => 'Valor inválido.',
        'out_of_range' => 'Valor fora da faixa permitida.',
        'duplicate' => 'Valor repetido.',
        'before_next_due' => 'A expiração deve ser posterior à primeira verificação.',
        'expired' => 'A data já passou.',
        'not_schedulable' => 'Este ativo não pode receber uma agenda.',
        'not_active' => 'O AGENT escolhido não tem vínculo ativo com a organização.',
        'unknown_timezone' => 'Fuso horário desconhecido.',
        'conflicts_with_clear' => 'Não é possível alterar e limpar o campo ao mesmo tempo.',
        // --- W1 (contas, sessões e permissões do operador) ---
        'immutable' => 'Este campo não pode ser alterado.',
        'not_editable' => 'Este campo não pode ser alterado aqui.',
        'before_start' => 'A validade deve terminar depois do início.',
        'exceeds_ceiling' => 'A validade passa do teto permitido para esta permissão.',
        'not_operator' => 'A conta escolhida não é um operador ativo desta organização.',
        'unknown_site' => 'O site escolhido não existe nesta organização.',
        'unknown_asset' => 'O ativo escolhido não existe nesta organização.',
    ];

    /**
     * Membro `errors` (campo => código curto) do 400 do SERVER, como erros de campo do formulário. Os campos que a tela
     * não tem viram uma linha em `$general`, com o nome do campo, para nada se perder. Sem `errors` (resposta antiga ou
     * outro formato), devolve [] e o controlador usa a mensagem geral que já tinha. Nomes e códigos são strings
     * estáticas do SERVER; mesmo assim só `[a-z0-9_]` passa, e nada do texto da requisição volta ao formulário.
     *
     * @param  list<string>|array<string,string>  $fields  campos do formulário (lista) ou servidor => formulário (mapa)
     * @return array<string,string>
     */
    protected static function serverFieldErrors(ServerResponse $response, array $fields, string $general): array
    {
        $errors = $response->json('errors');
        if (! is_array($errors) || $errors === []) {
            return [];
        }
        $map = array_is_list($fields) ? array_combine($fields, $fields) : $fields;
        $result = [];
        $other = [];
        foreach ($errors as $field => $code) {
            if (! is_string($field) || ! is_string($code) || preg_match('/^[a-z0-9_]{1,64}$/D', $field) !== 1 || preg_match('/^[a-z0-9_]{1,64}$/D', $code) !== 1) {
                continue;
            }
            $message = self::FIELD_MESSAGES[$code] ?? 'Valor inválido.';
            if (isset($map[$field])) {
                $result[$map[$field]] = $message;
            } else {
                $other[] = "$field: $message";
            }
        }
        if ($other !== []) {
            $result[$general] = 'O SERVER recusou: '.implode(' ', $other);
        }

        return $result;
    }

    /** Limite do SERVER para senhas (DEC-053): 1024 BYTES, não caracteres; a WEB mede o mesmo, para a mensagem sair daqui. */
    private const PASSWORD_MAX_BYTES = 1024;

    /**
     * Regras de uma senha digitada: texto, obrigatório e no máximo 1024 bytes (UTF-8). O mínimo e o resto da política
     * são do SERVER; senha curta chega a ele e volta como `password_policy`, com mensagem própria.
     *
     * @return array<int,mixed>
     */
    protected static function passwordRules(): array
    {
        return ['required', 'string', function (string $attribute, mixed $value, \Closure $fail): void {
            if (is_string($value) && strlen($value) > self::PASSWORD_MAX_BYTES) {
                $fail('A senha é longa demais: o limite é de '.self::PASSWORD_MAX_BYTES.' bytes (letras acentuadas contam mais de um). Use uma frase-senha mais curta.');
            }
        }];
    }

    /**
     * 401 do SERVER: o SERVER é a autoridade da sessão (DEC-102), então a WEB descarta a sua por inteiro
     * (token, usuário, organização ativa e CSRF), não só o token. Público e estático para o middleware da expiração
     * absoluta (8 h) usar o mesmo caminho.
     */
    public static function expired(Request $request): RedirectResponse
    {
        $request->session()->invalidate();
        $request->session()->regenerateToken();
        // DEC-104: em produção o histórico do Inertia é cifrado e este pedido faz o cliente descartar a chave, tornando
        // ilegíveis os estados de página guardados. Fora de produção (sem cifra) só limpa o cache de prefetch.
        Inertia::clearHistory();

        return redirect()->route('login')->with('sessionExpired', true);
    }

    /**
     * Erro de transporte ou 5xx DEPOIS do envio: o SERVER pode ter aplicado a operação. Nunca dizer
     * "não foi criada/alterada" — o resultado é incerto e o operador deve conferir antes de repetir.
     *
     * @param  bool  $sameKey  repetir com os MESMOS dados reaproveita a Idempotency-Key (a tela deriva a chave do
     *                         conteúdo do payload); dados alterados valem como operação nova
     */
    protected function uncertain(string $field, bool $sameKey = true): RedirectResponse
    {
        return back()->withErrors([$field => 'Não foi possível confirmar o resultado: o SERVER pode ter aplicado a operação. Confira a lista antes de repetir'
            .($sameKey ? '; repetir com os mesmos dados usa a mesma chave de idempotência e não duplica.' : '.')]);
    }
}
