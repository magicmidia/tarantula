<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\RelaysCompliance;
use App\Services\ServerApi;
use App\Support\TerminalAdmin;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Configurações do terminal da organização (05-T7/T9, DEC-022/024/038): interruptor de Telnet, gravação e prazos. A WEB só adapta: quem pode
 * (`terminal_policy.manage`), o TOTP ao LIGAR Telnet ou gravação, a revisão (`If-Match`), a chave de gravação da instalação e a auditoria são
 * decisão do SERVER. O corpo (que leva o TOTP) nunca é registrado, devolvido nem posto em URL: só `RelaysCompliance::relay` o repassa.
 */
class TerminalSettingsController extends Controller
{
    use RelaysCompliance;

    public function show(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        try {
            $response = $api->request((string) $request->session()->get('server_token'))->get($this->org($organizationId).'/terminal-settings');
        } catch (\Throwable) {
            return $this->render($request, $organizationId, 'unavailable', null);
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->status() === 404) {
            abort(404);
        }
        if ($response->status() === 403) {
            return $this->render($request, $organizationId, 'forbidden', null);
        }
        $settings = $response->successful() ? TerminalAdmin::settings($response->json()) : null;

        return $this->render($request, $organizationId, $settings === null ? 'unavailable' : 'ready', $settings);
    }

    public function update(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = Validator::make($request->all(), [
            'telnet_enabled' => ['nullable', 'boolean'],
            'recording_enabled' => ['nullable', 'boolean'],
            'idle_seconds' => ['nullable', 'integer', 'between:60,600'],
            'max_seconds' => ['nullable', 'integer', 'between:300,14400'],
            'totp_code' => ['nullable', 'string', 'regex:/^[0-9]{6}$/D'],
            'current_password' => ['nullable', 'string', 'max:1024'],
            'revision' => ['required', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        if ($input->fails()) {
            return TerminalAdmin::invalid($input->errors()->keys());
        }
        $data = $input->validated();
        $body = [];
        foreach (['telnet_enabled', 'recording_enabled'] as $flag) {
            if (isset($data[$flag])) {
                $body[$flag] = (bool) $data[$flag];
            }
        }
        foreach (['idle_seconds', 'max_seconds'] as $seconds) {
            if (isset($data[$seconds])) {
                $body[$seconds] = (int) $data[$seconds];
            }
        }
        foreach (['totp_code', 'current_password'] as $proof) {
            if (isset($data[$proof]) && $data[$proof] !== '') {
                $body[$proof] = $data[$proof];
            }
        }

        return $this->relay($request, $api, 'PUT', $this->org($organizationId).'/terminal-settings', $body,
            ['If-Match' => '"'.$data['revision'].'"', 'Idempotency-Key' => $data['idempotency_key']], true, fn (mixed $json): ?array => TerminalAdmin::settings($json));
    }

    /** @param array<string,mixed>|null $settings */
    private function render(Request $request, string $organizationId, string $state, ?array $settings): Response
    {
        return Inertia::render('Settings/Terminal', [
            'user' => $request->session()->get('server_user'),
            'serverState' => $state === 'unavailable' ? 'unavailable' : 'ready',
            'organizationId' => $organizationId,
            'state' => $state,
            'settings' => $settings,
        ]);
    }
}
