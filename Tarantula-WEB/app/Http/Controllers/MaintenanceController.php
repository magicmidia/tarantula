<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use Illuminate\Http\Client\Response as ServerResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Configurações > Manutenção (07-T17, DEC-138). Estado do modo manutenção (`GET /maintenance`) e da cerca de restauração
 * (`GET /restore-hold`) e a liberação da cerca (`POST /restore-hold/release`). O SERVER decide tudo: só administrador global por
 * sessão de pessoa, TOTP, mudança pendente, repetição; a WEB só adapta chamadas e traduz o resultado. Criar e restaurar pacotes de
 * backup NÃO existem na API (console do host do SERVER) e esta tela não finge que existem.
 *
 * O código TOTP vai ao SERVER e só a ele: não é guardado na sessão, não entra em erro nem em prop de página.
 */
class MaintenanceController extends Controller
{
    public function show(Request $request, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        try {
            $identity = $api->request($token)->get('/api/v1/auth/me');
            $reads = $api->getMany($token, ['maintenance' => '/api/v1/maintenance', 'hold' => '/api/v1/restore-hold']);
        } catch (\Throwable) {
            $reads = [];
            $identity = null;
        }
        $replies = array_filter([$identity, $reads['maintenance'] ?? null, $reads['hold'] ?? null], fn ($reply) => $reply instanceof ServerResponse);
        foreach ($replies as $reply) {
            if ($reply->unauthorized()) {
                return $this->expired($request);
            }
        }
        $user = $identity instanceof ServerResponse && $identity->successful() ? $identity->json() : null;

        return Inertia::render('Settings/Maintenance', [
            'user' => $user ?? $request->session()->get('server_user'),
            'serverState' => $user !== null ? 'ready' : 'unavailable',
            'maintenance' => $this->panel($reads['maintenance'] ?? null, $this->maintenance(...)),
            'hold' => $this->panel($reads['hold'] ?? null, $this->hold(...)),
            'success' => $request->session()->get('success'),
        ]);
    }

    public function release(Request $request, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'confirmation' => ['required', 'string', 'in:LIBERAR'],
            'note' => ['required', 'string', 'max:500', 'regex:/^[^\p{Cc}]+$/uD'],
            'totp_code' => ['required', 'string', 'regex:/^[0-9]{6}$/D'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ], [
            'confirmation.*' => 'Digite a palavra LIBERAR, em maiúsculas, para confirmar.',
            'note.required' => 'Escreva a observação que fica na auditoria.',
            'note.max' => 'A observação tem no máximo 500 caracteres.',
            'note.regex' => 'A observação não pode ter caracteres de controle.',
            'totp_code.*' => 'O código TOTP tem 6 dígitos.',
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();

        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders(['Idempotency-Key' => $input['idempotency_key']])
                ->post('/api/v1/restore-hold/release', [
                    'confirmation' => $input['confirmation'], 'note' => $input['note'], 'totp_code' => $input['totp_code'],
                ]);
        } catch (\Throwable) {
            return $this->undone();
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        $code = $response->json('code');
        // 503 `maintenance` é recusa definitiva (o SERVER não gravou nada); qualquer outro 5xx pode ter gravado.
        if ($response->serverError() && ! ($response->status() === 503 && $code === 'maintenance')) {
            return $this->undone();
        }
        if ($response->status() === 400 && ($fields = self::serverFieldErrors($response, ['confirmation', 'note', 'totp_code'], 'release')) !== []) {
            return back()->withErrors($fields);
        }
        if (! $response->successful()) {
            return $this->refused($response, is_string($code) ? $code : null);
        }

        $restart = $response->json('restart_required') === true ? ' Reinicie o SERVER: a liberação não liga o canal dos AGENTs, só o reinício liga.' : '';

        // `sessions_revoked` só existe no resumo quando a tabela da cerca estava vazia: então o SERVER revogou TODAS as sessões, a de quem liberou
        // inclusive (no caso normal a restauração já as revogou e a liberação mantém esta). A sessão da WEB acabou: sem isto o próximo GET
        // daria 401 e a mensagem de sucesso se perderia.
        if (is_int($response->json('summary.sessions_revoked'))) {
            $request->session()->invalidate();
            $request->session()->regenerateToken();
            Inertia::clearHistory();

            return redirect()->route('login')->with('status', 'Cerca de restauração liberada pelo SERVER. A tabela da cerca estava vazia, então o SERVER revogou todas as sessões, inclusive a sua: entre novamente.'.$restart);
        }

        return redirect()->route('settings.maintenance')->with('success', 'Cerca de restauração liberada pelo SERVER.'.$restart);
    }

    /**
     * Liga ou desliga o modo manutenção (07-T18, DEC-139). A prova da pessoa (código TOTP com o fator ligado, senha atual com ele
     * desligado), a palavra da direção e a revisão lida vão ao SERVER, que decide e recusa; a prova só viaja no corpo da chamada:
     * nunca vai à sessão, a erro, a prop de página nem a log. Resultado incerto (5xx, falha de conexão) nunca vira "recusado".
     */
    public function toggle(Request $request, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'enabled' => ['required', 'boolean'],
            'revision' => ['required', 'integer', 'min:1'],
            'confirmation' => ['required', 'string'],
            'totp_code' => ['required_without:current_password', 'nullable', 'string', 'regex:/^[0-9]{6}$/D'],
            'current_password' => ['required_without:totp_code', 'nullable', 'string', 'max:1024'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ], [
            'totp_code.*' => 'O código TOTP tem 6 dígitos.',
            'current_password.*' => 'Digite a sua senha atual.',
        ]);
        $validator->after(function ($validator) use ($request): void {
            $word = $request->boolean('enabled') ? 'LIGAR' : 'DESLIGAR';
            if ($request->input('confirmation') !== $word) {
                $validator->errors()->add('confirmation', "Digite a palavra $word, em maiúsculas, para confirmar.");
            }
        });
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();
        $enabled = (bool) $input['enabled'];
        $proof = array_filter(['totp_code' => $input['totp_code'] ?? null, 'current_password' => $input['current_password'] ?? null], fn ($value) => is_string($value) && $value !== '');

        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders(['Idempotency-Key' => $input['idempotency_key'], 'If-Match' => '"'.$input['revision'].'"'])
                ->patch('/api/v1/maintenance', ['enabled' => $enabled, 'confirmation' => $input['confirmation']] + $proof);
        } catch (\Throwable) {
            return $this->toggleUndone();
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->toggleUndone();
        }
        if ($response->status() === 400 && ($fields = self::serverFieldErrors($response, ['confirmation', 'totp_code', 'current_password'], 'toggle')) !== []) {
            return back()->withErrors($fields);
        }
        if (! $response->successful()) {
            return $this->toggleRefused($response, $response->json('code'), isset($proof['current_password']));
        }

        return redirect()->route('settings.maintenance')->with('success', $enabled
            ? 'Modo manutenção ligado pelo SERVER: toda escrita está bloqueada até você desligá-lo.'
            : 'Modo manutenção desligado pelo SERVER: as escritas voltaram.');
    }

    private function toggleRefused(ServerResponse $response, mixed $code, bool $byPassword): RedirectResponse
    {
        if ($response->status() === 403 && $code === 'reauthentication_failed') {
            return back()->withErrors([$byPassword ? 'current_password' : 'totp_code' => $byPassword
                ? 'A senha atual está incorreta. O modo manutenção não foi alterado; erros seguidos bloqueiam o login.'
                : 'O código TOTP está incorreto ou já foi usado. O modo manutenção não foi alterado. Espere o próximo código do autenticador e tente de novo; erros seguidos bloqueiam o login.']);
        }
        $retry = min(max((int) $response->header('Retry-After'), 0), 86400);

        return back()->withErrors(['toggle' => match (true) {
            $response->status() === 403 => 'Somente um administrador global altera o modo manutenção, pela própria sessão. Nada foi alterado.',
            $response->status() === 412 => 'O estado mudou desde que você o abriu. O estado abaixo foi atualizado: confira e tente de novo. Nada foi alterado.',
            $code === 'idempotency_conflict' => 'A chave desta operação já foi usada para outra mudança. Reabra o diálogo e tente de novo. Nada foi alterado.',
            $response->status() === 429 => 'Muitas provas erradas: o login está bloqueado por um tempo'.($retry > 0 ? ' (cerca de '.$retry.' s)' : '').'. Nada foi alterado.',
            default => 'O SERVER recusou a mudança. Nada foi alterado.',
        }]);
    }

    private function toggleUndone(): RedirectResponse
    {
        return back()->withErrors(['toggle' => 'Não foi possível confirmar o resultado: o SERVER pode ter alterado o modo manutenção. Atualize o estado antes de repetir; repetir com a mesma revisão usa a mesma chave e não altera duas vezes.']);
    }

    private function refused(ServerResponse $response, ?string $code): RedirectResponse
    {
        if ($response->status() === 403 && $code === 'reauthentication_failed') {
            return back()->withErrors(['totp_code' => 'O código TOTP está incorreto ou já foi usado. A cerca continua retida. Espere o próximo código do autenticador e tente de novo; erros seguidos bloqueiam o login.']);
        }
        $retry = min(max((int) $response->header('Retry-After'), 0), 86400);
        $pending = $response->json('changes_to_cancel');

        return back()->withErrors(['release' => match (true) {
            $response->status() === 403 => 'Somente um administrador global libera a cerca de restauração, pela própria sessão. Nada foi liberado.',
            $code === 'restore_not_held' => 'A cerca não está retida: o banco nunca foi restaurado ou ela já foi liberada. O estado abaixo foi atualizado.',
            $code === 'restore_changes_pending' => 'Ainda há '.(is_int($pending) && $pending > 0 ? $pending.' '.($pending === 1 ? 'mudança' : 'mudanças') : 'mudança').' que o SERVER poderia entregar a um AGENT. Cancele-'.($pending === 1 ? 'a' : 'as').' pela API (que continua no ar com a cerca retida) e tente de novo. Nenhum código foi gasto.',
            $code === 'idempotency_conflict' => 'A chave desta operação já foi usada com outra observação. Reabra o diálogo e tente de novo. Nada foi liberado.',
            $response->status() === 429 => 'Muitos códigos errados: o login está bloqueado por um tempo'.($retry > 0 ? ' (cerca de '.$retry.' s)' : '').'. Nada foi liberado.',
            $response->status() === 503 => 'O modo manutenção está ligado e o SERVER bloqueia toda escrita. Desligue-o no painel Modo manutenção, acima, e tente de novo. Nada foi liberado.',
            default => 'O SERVER recusou a liberação. Nada foi liberado.',
        }]);
    }

    private function undone(): RedirectResponse
    {
        return back()->withErrors(['release' => 'Não foi possível confirmar o resultado: o SERVER pode ter liberado a cerca. Atualize o estado antes de repetir; repetir com a mesma observação usa a mesma chave e não libera duas vezes.']);
    }

    /**
     * @param  callable(mixed):?array<string,mixed>  $shape  JSON do SERVER => dados da tela, ou null se fora da forma esperada
     * @return array{state:string,data:?array<string,mixed>}
     */
    private function panel(mixed $reply, callable $shape): array
    {
        if (! $reply instanceof ServerResponse) {
            return ['state' => 'unavailable', 'data' => null];
        }
        if ($reply->status() === 403) {
            return ['state' => 'forbidden', 'data' => null];
        }
        $data = $reply->successful() ? $shape($reply->json()) : null;

        return $data === null ? ['state' => 'unavailable', 'data' => null] : ['state' => 'ready', 'data' => $data];
    }

    private function maintenance(mixed $json): ?array
    {
        if (! is_array($json) || ! is_bool($json['enabled'] ?? null)) {
            return null;
        }
        foreach (['retry_after_seconds', 'min_agent_protocol_minor', 'server_protocol_minor', 'revision', 'updated_at_unix_seconds'] as $field) {
            if (! is_int($json[$field] ?? null)) {
                return null;
            }
        }

        return array_intersect_key($json, array_flip(['enabled', 'retry_after_seconds', 'min_agent_protocol_minor', 'server_protocol_minor', 'revision', 'updated_at_unix_seconds']))
            + ['updated_by' => is_string($json['updated_by'] ?? null) ? $json['updated_by'] : null];
    }

    private function hold(mixed $json): ?array
    {
        if (! is_array($json) || ! in_array($json['state'] ?? null, ['held', 'live'], true) || ! is_bool($json['restart_required'] ?? null)) {
            return null;
        }
        $backup = $json['backup_id'] ?? null;
        $summary = $json['summary'] ?? null;
        if (($backup !== null && (! is_string($backup) || preg_match('/^[0-9a-f]{32}$/D', $backup) !== 1)) || ($summary !== null && ! is_array($summary))) {
            return null;
        }

        return [
            'state' => $json['state'], 'backup_id' => $backup, 'restart_required' => $json['restart_required'],
            'held_at_unix_seconds' => self::int($json['held_at_unix_seconds'] ?? null), 'released_at_unix_seconds' => self::int($json['released_at_unix_seconds'] ?? null),
            'released_by' => is_string($json['released_by'] ?? null) ? $json['released_by'] : null,
            'summary' => $summary === null ? null : $this->summary($summary),
        ];
    }

    /** Só números (e o mapa de tarefas por estado): nada do SERVER entra na tela além do que ela mostra. */
    private function summary(array $summary): array
    {
        $jobs = [];
        foreach (is_array($summary['jobs'] ?? null) ? $summary['jobs'] : [] as $state => $count) {
            if (is_string($state) && preg_match('/^[a-z_]{1,32}$/D', $state) === 1 && is_int($count) && $count >= 0) {
                $jobs[$state] = $count;
            }
        }
        $out = ['jobs' => $jobs];
        foreach (['changes_to_cancel', 'outbox_pending', 'sessions_revoked', 'service_tokens_revoked', 'write_authorizations_revoked', 'change_grants_revoked', 'terminal_grants_revoked'] as $field) {
            $out[$field] = self::int($summary[$field] ?? null);
        }
        $out['last_receipt_at'] = self::int($summary['last_receipt_at'] ?? null);
        $out['last_audit_at'] = self::int($summary['last_audit_at'] ?? null);

        return $out;
    }

    private static function int(mixed $value): ?int
    {
        return is_int($value) ? $value : null;
    }
}
