<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\RelaysCompliance;
use App\Services\ServerApi;
use App\Support\CredentialList;
use App\Support\TerminalAdmin;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;

/**
 * Declaração da credencial SOMENTE-LEITURA do terminal de um ativo (05-T7 H1, 05-T9). O administrador DECLARA que o usuário do equipamento só tem
 * privilégio de leitura; o SERVER não consegue verificá-lo (a tela diz "declarada", nunca "verificada"). O SERVER decide: `credential.manage`, o
 * TOTP, a revisão presa ao perfil (mudou o perfil, redeclarar), a disjunção com as credenciais de coleta (`409 credential_not_disjoint`), o
 * máximo de 2 e a auditoria. A WEB repassa; o TOTP vai só no corpo e nada do corpo é registrado nem devolvido.
 */
class TerminalCredentialsController extends Controller
{
    use RelaysCompliance;

    /** Perfis de uma organização lidos para escolher (3 páginas de 100): acima disso o aviso `truncated` aparece na tela. */
    private const PAGES = 3;

    /**
     * Perfis que PODEM ser a credencial de leitura (finalidade `asset`, tipo SSH ou Telnet, ativos), com a marca dos que já servem à coleta/mudanças
     * DESTE ativo (o SERVER recusa por ORGANIZAÇÃO, 0451: um perfil de coleta de qualquer ativo não pode ser de leitura; esta lista só vê os vínculos deste ativo). Só metadados; a API de perfis nunca devolve segredo. É cortesia da tela: a decisão é do SERVER.
     */
    public function candidates(Request $request, string $organizationId, string $assetId, ServerApi $api): JsonResponse
    {
        $no = ['Cache-Control' => 'no-store'];
        $token = (string) $request->session()->get('server_token');
        $list = CredentialList::load($api, $token, $organizationId, maxPages: self::PAGES);
        if ($list['status'] === 'expired') {
            self::expired($request);

            return response()->json(['ok' => false, 'state' => 'unauthorized'], 401, $no);
        }
        if ($list['status'] !== 'ready') {
            return response()->json($list['status'] === 'unavailable' ? ['ok' => false, 'state' => 'unavailable']
                : ['ok' => false, 'state' => 'refused', 'status' => $list['status'] === 'forbidden' ? 403 : 404, 'code' => null, 'errors' => [], 'retry_after' => null, 'limit' => null], 200, $no);
        }
        $linked = null;
        try {
            $links = $api->request($token)->get($this->org($organizationId).'/assets/'.rawurlencode($assetId).'/credentials');
            $data = $links->successful() ? $links->json('data') : null;
            if (is_array($data)) {
                $linked = array_values(array_filter(array_map(fn (mixed $row): ?string => is_array($row) && is_string($row['credential_id'] ?? null) ? $row['credential_id'] : null, $data)));
            }
        } catch (\Throwable) {
            $linked = null;
        }
        $profiles = [];
        foreach (CredentialList::forAssets($list['data']) as $profile) {
            if (! is_string($profile['id'] ?? null) || ! is_string($profile['name'] ?? null) || ! in_array($profile['type'] ?? null, TerminalAdmin::KINDS, true)) {
                continue;
            }
            $profiles[] = [
                'id' => $profile['id'], 'name' => $profile['name'], 'type' => $profile['type'], 'username' => is_string($profile['username'] ?? null) ? $profile['username'] : null,
                'expired' => ($profile['state'] ?? 'active') === 'expired', 'in_collection' => $linked === null ? null : in_array($profile['id'], $linked, true),
            ];
        }

        return response()->json(['ok' => true, 'status' => 200, 'data' => ['profiles' => $profiles, 'truncated' => $list['truncated'], 'links_known' => $linked !== null], 'row_version' => null], 200, $no);
    }

    public function update(Request $request, string $organizationId, string $assetId, ServerApi $api): JsonResponse
    {
        $input = Validator::make($request->all(), [
            'credential_ids' => ['present', 'array', 'max:2'],
            'credential_ids.*' => ['string', 'regex:/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D', 'distinct'],
            'declaration' => ['required', 'boolean'],
            'totp_code' => ['nullable', 'string', 'regex:/^[0-9]{6}$/D'],
            'current_password' => ['nullable', 'string', 'max:1024'],
            'revision' => ['required', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        if ($input->fails()) {
            return TerminalAdmin::invalid($input->errors()->keys());
        }
        $data = $input->validated();
        $body = ['credential_ids' => array_values($data['credential_ids']), 'declaration' => (bool) $data['declaration']]
            + array_filter(['totp_code' => $data['totp_code'] ?? null, 'current_password' => $data['current_password'] ?? null], fn ($value) => is_string($value) && $value !== '');

        return $this->relay($request, $api, 'PUT', $this->org($organizationId).'/assets/'.rawurlencode($assetId).'/terminal-credentials', $body,
            ['If-Match' => '"'.$data['revision'].'"', 'Idempotency-Key' => $data['idempotency_key']], true, fn (mixed $json): ?array => TerminalAdmin::credentials($json));
    }
}
