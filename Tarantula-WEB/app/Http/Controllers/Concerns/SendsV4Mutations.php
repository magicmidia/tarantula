<?php

namespace App\Http\Controllers\Concerns;

use App\Services\ServerApi;
use Illuminate\Http\Client\Response as ServerResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;

/**
 * Mutação ao SERVER das telas de credenciais, retenção e entrega (V4), no mesmo molde de {@see SendsServerMutations}: transporte
 * e 5xx são resultado INCERTO, 401 encerra a sessão, o resto vira mensagem pt-BR. A diferença é o `errors` do 400: aqui os
 * campos do segredo chegam como `secret.<membro>` (com ponto) e há códigos próprios (`not_allowed`, `criterion_required`...).
 * Nada do corpo (que pode levar um segredo) é registrado nem devolvido ao formulário.
 */
trait SendsV4Mutations
{
    /** Mensagem por código curto do `errors` (campo => código) do 400; código novo cai em "Valor inválido.". */
    private const V4_FIELD_MESSAGES = [
        'required' => 'Campo obrigatório.',
        'too_long' => 'Valor longo demais.',
        'too_large' => 'Valor grande demais.',
        'invalid_format' => 'Formato inválido.',
        'invalid_value' => 'Valor inválido.',
        'out_of_range' => 'Valor fora da faixa permitida.',
        'duplicate' => 'Valor repetido.',
        'not_allowed' => 'Este tipo de credencial não usa este campo.',
        'requires_auth_password' => 'A senha de privacidade só vale junto com a de autenticação.',
        'conflicts_with_clear' => 'Não é possível alterar e limpar o campo ao mesmo tempo.',
        'criterion_required' => 'Para ligar a retenção, informe a idade máxima, a quantidade de versões ou as duas.',
        'expired' => 'A data já passou.',
        'not_found' => 'Não encontrado nesta organização.',
        'immutable' => 'Este campo não pode ser alterado.',
        // Exportação Git (03-T17): códigos de `errors` do destino e do perfil de finalidade `git_export`.
        'purpose_not_allowed' => 'A finalidade deste perfil não permite este uso: perfil de dispositivo e perfil de exportação Git não se trocam.',
        'type_not_supported' => 'O tipo deste perfil não serve ao endereço: ssh:// usa chave SSH; https:// usa token ou usuário e senha.',
        'not_applicable' => 'Não se aplica a este endereço.',
        'host_allowlist_required' => 'A instalação ainda não definiu a lista de hosts permitidos (TARANTULA_GIT_EXPORT_ALLOWED_HOSTS): nenhum destino é alcançável. Peça a quem opera o SERVER.',
        'host_not_allowed' => 'O host não está na lista de hosts permitidos da instalação (IP literal só se listado exatamente; loopback, link-local e metadados são sempre recusados).',
        'invalid_url' => 'Endereço inválido.',
        'scheme_not_allowed' => 'Só https:// e ssh:// são aceitos.',
        'ssh_user_required' => 'O endereço ssh:// precisa do usuário (ssh://usuario@host/caminho).',
        'credentials_in_url' => 'Não ponha usuário e senha no endereço: use o perfil de credencial.',
        'invalid_host_key' => 'Chave de host inválida: informe “tipo base64”, como no known_hosts.',
        'host_key_algorithm_not_allowed' => 'Este tipo de chave de host não é aceito.',
        // --- 04-T14: alertas, notificações, agendas, janelas e relatório de problema ---
        'secret_suspected' => 'O texto parece conter um segredo (senha, token ou chave). Remova-o: nada disso deve ir no relatório.',
        'path_not_allowed' => 'Neste formato o endereço não leva caminho: o caminho do webhook fica no perfil de credencial.',
        'cron_invalid' => 'Expressão cron inválida (cinco campos: minuto hora dia mês dia-da-semana).',
        'cron_never_fires' => 'Esta expressão nunca dispara.',
        'time_zone_invalid' => 'Fuso horário inválido.',
        'time_zone_unknown' => 'Fuso horário desconhecido.',
        'exactly_one_of_asset_id_or_filter' => 'Informe um dispositivo OU um filtro (site, etiqueta, modelo), não os dois nem nenhum.',
        'not_allowed_for_kind' => 'Este campo não vale para este tipo de agenda.',
        'target_not_allowed_for_kind' => 'Este tipo de agenda não escolhe dispositivo nem filtro.',
        'cannot_change' => 'O tipo não pode mudar.',
        'unknown' => 'Valor desconhecido.',
    ];

    /**
     * @param  array<string,string>  $headers  If-Match, Idempotency-Key etc.
     * @param  array<string,mixed>|null  $body
     * @param  string  $key  campo geral do erro
     * @param  array<string,string>  $fields  campo do SERVER (pode ter ponto) => campo do formulário (sem ponto)
     * @param  array<int|string,array{0:string,1:string}|\Closure>  $problems  `code` do problema, status ou `status:NNN` (chave de texto: sobrevive ao `...` de um array, que renumera as inteiras) => [campo, mensagem], ou função da resposta que a devolve
     */
    protected function mutateV4(Request $request, ServerApi $api, string $method, string $path, ?array $body, array $headers, string $key, array $fields, array $problems, bool $sameKey = true): ServerResponse|RedirectResponse
    {
        try {
            $pending = $api->request((string) $request->session()->get('server_token'))->withHeaders($headers);
            $response = $body === null ? $pending->send($method, $path) : $pending->send($method, $path, ['json' => $body]);
        } catch (\Throwable) {
            return $this->uncertain($key, $sameKey);
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        $code = $response->json('code');
        // 5xx é resultado incerto, salvo recusa definitiva que o SERVER nomeia (ex.: 503 sem chave de cifra: "nada foi gravado").
        if ($response->serverError() && ! (is_string($code) && isset($problems[$code]))) {
            return $this->uncertain($key, $sameKey);
        }
        if ($response->status() === 400 && ($errors = $this->v4FieldErrors($response, $fields, $key)) !== []) {
            return back()->withErrors($errors);
        }
        if (! $response->successful()) {
            $known = (is_string($code) ? $problems[$code] ?? null : null) ?? $problems[$response->status()] ?? $problems['status:'.$response->status()] ?? [$key, 'O SERVER recusou a operação.'];
            [$field, $message] = $known instanceof \Closure ? $known($response) : $known;

            return back()->withErrors([$field => $message]);
        }

        return $response;
    }

    /**
     * @param  array<string,string>  $fields
     * @return array<string,string>
     */
    private function v4FieldErrors(ServerResponse $response, array $fields, string $general): array
    {
        $errors = $response->json('errors');
        if (! is_array($errors) || $errors === []) {
            return [];
        }
        $result = [];
        $other = [];
        foreach ($errors as $field => $code) {
            if (! is_string($field) || ! is_string($code) || preg_match('/^[a-z0-9_.]{1,64}$/D', $field) !== 1 || preg_match('/^[a-z0-9_]{1,64}$/D', $code) !== 1) {
                continue;
            }
            $message = self::V4_FIELD_MESSAGES[$code] ?? 'Valor inválido.';
            if (isset($fields[$field])) {
                $result[$fields[$field]] = $message;
            } else {
                $other[] = "$field: $message";
            }
        }
        if ($other !== []) {
            $result[$general] = 'O SERVER recusou: '.implode(' ', $other);
        }

        return $result;
    }
}
