<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\RelaysCompliance;
use App\Services\ServerApi;
use App\Support\OpsRead;
use App\Support\WriteAdmin;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Configurações > Escrita (04-T7, DEC-020/035): a política de escrita offline da organização (desligada por padrão; tetos por tipo de ação) e a
 * lista de autorizações de escrita com "Revogar". A WEB só adapta: quem pode (`write_policy.manage`, `change.manage`), a prova fresca (código com
 * o fator ligado, senha com ele desligado), o teto e a revogação são decisão do SERVER. O corpo (que leva a prova) nunca é registrado, devolvido
 * nem posto em URL: só `RelaysCompliance::relay` o repassa.
 */
class WriteSettingsController extends Controller
{
    use RelaysCompliance;

    private const PAGE = 25;

    public function show(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $base = $this->org($organizationId);
        $state = OpsRead::oneOf($request->query('state'), WriteAdmin::STATES);
        $cursor = OpsRead::cursor($request->query('cursor'));
        $policy = OpsRead::get($api, $token, $base.'/write-policy');
        $list = OpsRead::get($api, $token, $base.'/write-authorizations?'.http_build_query(['limit' => self::PAGE] + ($cursor !== null ? ['cursor' => $cursor] : []) + ($state !== null ? ['state' => $state] : [])));
        if ($policy['state'] === 'expired' || $list['state'] === 'expired') {
            return self::expired($request);
        }
        if ($policy['state'] === 'not_found' && $list['state'] === 'not_found') {
            abort(404);
        }
        $shaped = $policy['state'] === 'ready' ? WriteAdmin::policy($policy['json']) : null;
        $rows = $list['state'] === 'ready' ? $this->rows($list['json']['data'] ?? null) : null;
        $next = $list['json']['next_cursor'] ?? null;

        return Inertia::render('Settings/Write', [
            'user' => $request->session()->get('server_user'),
            'serverState' => $policy['state'] === 'unavailable' && $list['state'] === 'unavailable' ? 'unavailable' : 'ready',
            'organizationId' => $organizationId,
            'policy' => ['state' => $policy['state'] === 'ready' && $shaped === null ? 'unavailable' : $policy['state'], 'data' => $shaped],
            'authorizations' => ['state' => $list['state'] === 'ready' && $rows === null ? 'unavailable' : $list['state'], 'data' => $rows ?? [],
                'nextCursor' => $rows !== null && is_string($next) && $next !== '' ? $next : null],
            'filter' => $state,
        ]);
    }

    public function update(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $ceiling = ['nullable', 'integer', 'between:0,'.WriteAdmin::MAX_CEILING];
        $input = Validator::make($request->all(), [
            'offline_write_enabled' => ['required', 'boolean'],
            'ceilings' => ['present', 'array'],
            'ceilings.manual' => $ceiling, 'ceilings.restore' => $ceiling, 'ceilings.remediation' => $ceiling,
            'totp_code' => ['nullable', 'string', 'regex:/^[0-9]{6}$/D'],
            'current_password' => ['nullable', 'string', 'max:1024'],
            'revision' => ['required', 'integer', 'min:1'],
        ]);
        if ($input->fails()) {
            return WriteAdmin::invalid($input->errors()->keys());
        }
        $data = $input->validated();
        $ceilings = [];
        foreach (WriteAdmin::TYPES as $type) {
            if (isset($data['ceilings'][$type])) {
                $ceilings[$type] = (int) $data['ceilings'][$type];
            }
        }
        $body = ['offline_write_enabled' => (bool) $data['offline_write_enabled'], 'ceilings' => (object) $ceilings];
        foreach (['totp_code', 'current_password'] as $proof) {
            if (isset($data[$proof]) && $data[$proof] !== '') {
                $body[$proof] = $data[$proof];
            }
        }

        return $this->relay($request, $api, 'PUT', $this->org($organizationId).'/write-policy', $body, ['If-Match' => '"'.$data['revision'].'"'], true, fn (mixed $json): ?array => WriteAdmin::policy($json));
    }

    public function revoke(Request $request, string $organizationId, string $authorizationId, ServerApi $api): JsonResponse
    {
        $input = Validator::make($request->all(), ['revision' => ['required', 'integer', 'min:1']]);
        if ($input->fails()) {
            return WriteAdmin::invalid($input->errors()->keys());
        }

        return $this->relay($request, $api, 'POST', $this->org($organizationId).'/write-authorizations/'.rawurlencode($authorizationId).'/revoke', null,
            ['If-Match' => '"'.$input->validated()['revision'].'"'], true, fn (mixed $json): ?array => WriteAdmin::revoked($json));
    }

    /**
     * Lista inteira inválida se um item sair da forma (nunca "vazia" por engano).
     *
     * @return list<array<string,mixed>>|null
     */
    private function rows(mixed $data): ?array
    {
        if (! is_array($data)) {
            return null;
        }
        $rows = [];
        foreach ($data as $item) {
            $row = WriteAdmin::authorization($item);
            if ($row === null) {
                return null;
            }
            $rows[] = $row;
        }

        return $rows;
    }
}
