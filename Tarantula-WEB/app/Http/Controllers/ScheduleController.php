<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\SendsV4Mutations;
use App\Services\ServerApi;
use App\Support\OpsRead;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Agendamentos (03-T14/04-T12/04-T14): lista unificada de agendas (config, facts, avaliação de política, e as de status legadas só para
 * leitura), execuções, avaliações feitas pelo SERVER e janelas de mudança. A WEB não calcula próxima execução, validade nem quem pode:
 * mostra o que o SERVER devolve e envia o ato. A agenda é ato do administrador (a autorização tem validade explícita e o SERVER exige
 * a permissão de coleta do próprio administrador); não se oferece agenda de escrita. Janela de mudança só SINALIZA, não impede nada.
 */
class ScheduleController extends Controller
{
    use SendsV4Mutations;

    private const KINDS = ['config', 'facts', 'policy_evaluation', 'status'];

    private const STATES = ['active', 'paused', 'removed'];

    private const PAGE = 25;

    private const SCHEDULE = [
        'id' => 's', 'kind' => 's', 'name' => 's', 'state' => 's', 'effective_state' => '?s', 'revision' => '?i', 'model_sha256' => '?s', 'flow' => '?s', 'target' => '?a',
        'cadence' => '?a', 'starts_at_unix_seconds' => '?i', 'ends_at_unix_seconds' => '?i', 'authorization' => '?a', 'next_run_at_unix_seconds' => '?i', 'managed_by' => '?s',
    ];

    private const EXECUTION = [
        'id' => 's', 'source' => '?s', 'kind' => '?s', 'internal' => '?b', 'asset_id' => '?s', 'state' => '?s', 'failure_code' => '?s', 'closed_reason' => '?s', 'absorbed_slots' => '?i',
        'scheduled_at_unix_seconds' => '?i', 'recorded_at_unix_seconds' => '?i', 'started_at_unix_seconds' => '?i', 'finished_at_unix_seconds' => '?i', 'planned' => '?i', 'done' => '?i',
        'failed' => '?i', 'result' => '?a',
    ];

    private const WINDOW = ['id' => 's', 'name' => 's', 'state' => 's', 'enabled' => 'b', 'revision' => 'i', 'scope' => 'a', 'cron' => 's', 'time_zone' => 's', 'duration_minutes' => 'i',
        'valid_from_unix_seconds' => '?i', 'valid_until_unix_seconds' => '?i'];

    private const SCHEDULE_FIELDS = ['name' => 'name', 'kind' => 'kind', 'model_sha256' => 'model_sha256', 'policy_id' => 'policy_id', 'asset_id' => 'target', 'filter' => 'target',
        'cadence' => 'cadence', 'cadence.expression' => 'expression', 'cadence.time_zone' => 'time_zone', 'cadence.seconds' => 'seconds', 'valid_for_seconds' => 'valid_days'];

    private const WINDOW_FIELDS = ['name' => 'name', 'cron' => 'cron', 'time_zone' => 'time_zone', 'duration_minutes' => 'duration_minutes', 'scope' => 'scope', 'scope.kind' => 'scope', 'scope.values' => 'scope'];

    public function index(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $user = $request->session()->get('server_user');
        $base = $this->base($organizationId);
        $tab = OpsRead::oneOf($request->query('tab'), ['agendas', 'execucoes', 'janelas']) ?? 'agendas';
        $cursor = OpsRead::cursor($request->query('cursor'));
        $kind = OpsRead::oneOf($request->query('kind'), self::KINDS);
        $state = OpsRead::oneOf($request->query('state'), self::STATES);
        $selected = is_string($request->query('schedule')) && preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D', $request->query('schedule')) === 1 ? $request->query('schedule') : null;
        $page = ['limit' => self::PAGE] + ($cursor !== null ? ['cursor' => $cursor] : []);

        $list = match ($tab) {
            'execucoes' => $this->list($api, $token, $base.'/server-runs?'.http_build_query($page + ($kind === 'policy_evaluation' ? ['kind' => $kind] : [])), self::EXECUTION),
            'janelas' => $this->list($api, $token, $base.'/change-windows?'.http_build_query($page + ['state' => 'active']), self::WINDOW, $this->window(...)),
            default => $this->list($api, $token, $base.'/schedules?'.http_build_query($page + array_filter(['kind' => $kind, 'state' => $state], fn ($v) => $v !== null)), self::SCHEDULE),
        };
        $executions = null;
        if ($tab === 'agendas' && $selected !== null && $list['state'] === 'ready') {
            $executions = $this->list($api, $token, $base.'/schedules/'.rawurlencode($selected).'/executions?limit=20', self::EXECUTION);
        }
        if ($list['state'] === 'expired' || ($executions['state'] ?? '') === 'expired') {
            return $this->expired($request);
        }
        if ($list['state'] === 'not_found') {
            abort(404);
        }
        $caps = OpsRead::caps($api, $token, $organizationId, is_array($user) ? $user : null);

        return Inertia::render('Schedules/Index', [
            'user' => $user, 'serverState' => 'ready', 'organizationId' => $organizationId, 'caps' => $caps, 'tab' => $tab, 'filters' => ['kind' => $kind, 'state' => $state],
            'list' => $list, 'selected' => $selected, 'executions' => $executions, 'success' => $request->session()->get('success'),
            // Escolhas do diálogo "Nova agenda": só carregadas quando ele abre (`only: ['pickers']`).
            'pickers' => Inertia::optional(fn () => $this->pickers($api, $token, $base)),
        ]);
    }

    public function store(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $built = $this->scheduleBody($request, false);
        if ($built instanceof RedirectResponse) {
            return $built;
        }
        [$body, $input] = $built;
        $response = $this->mutateV4($request, $api, 'POST', $this->base($organizationId).'/schedules', $body, ['Idempotency-Key' => $input['idempotency_key']], 'schedule', self::SCHEDULE_FIELDS, [
            ...$this->problems(),
        ]);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Agenda criada no SERVER. Ela só roda dentro da validade da autorização que você deu ao criá-la.');
    }

    /** Editar = `replaceSchedule`: a definição inteira com a revisão (`If-Match`) e uma NOVA autorização do administrador. O tipo não muda. */
    public function update(Request $request, string $organizationId, string $scheduleId, ServerApi $api): RedirectResponse
    {
        $built = $this->scheduleBody($request, true);
        if ($built instanceof RedirectResponse) {
            return $built;
        }
        [$body, $input] = $built;
        $response = $this->mutateV4($request, $api, 'PUT', $this->base($organizationId).'/schedules/'.rawurlencode($scheduleId), $body, [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'schedule', self::SCHEDULE_FIELDS, $this->problems());

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Agenda atualizada no SERVER (nova revisão) com uma nova autorização sua, pela validade informada.');
    }

    public function pause(Request $request, string $organizationId, string $scheduleId, ServerApi $api): RedirectResponse
    {
        return $this->act($request, $api, $organizationId, $scheduleId, 'pause', 'Agenda pausada no SERVER: a autorização é mantida e nada novo roda enquanto estiver pausada.');
    }

    public function resume(Request $request, string $organizationId, string $scheduleId, ServerApi $api): RedirectResponse
    {
        return $this->act($request, $api, $organizationId, $scheduleId, 'resume', 'Agenda retomada no SERVER.', renew: true);
    }

    public function run(Request $request, string $organizationId, string $scheduleId, ServerApi $api): RedirectResponse
    {
        $request->validate(['confirm' => ['accepted']]);

        return $this->act($request, $api, $organizationId, $scheduleId, 'run', 'Execução pedida ao SERVER. Acompanhe o resultado no histórico da agenda.', ifMatch: false);
    }

    public function destroy(Request $request, string $organizationId, string $scheduleId, ServerApi $api): RedirectResponse
    {
        $request->validate(['confirm' => ['accepted']]);
        $input = $request->validate(['revision' => ['required', 'integer', 'min:1'], 'idempotency_key' => self::idempotencyKeyRules()]);
        $response = $this->mutateV4($request, $api, 'DELETE', $this->base($organizationId).'/schedules/'.rawurlencode($scheduleId), null, [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'schedule', [], $this->problems());

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Agenda removida no SERVER. O histórico dela continua e o identificador nunca é reaproveitado.');
    }

    public function cancelExecution(Request $request, string $organizationId, string $scheduleId, string $executionId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['confirm' => ['accepted'], 'idempotency_key' => self::idempotencyKeyRules()]);
        $response = $this->mutateV4($request, $api, 'POST', $this->base($organizationId).'/schedules/'.rawurlencode($scheduleId).'/executions/'.rawurlencode($executionId).'/cancel', null,
            ['Idempotency-Key' => $input['idempotency_key']], 'schedule', [], [
                'execution_finished' => ['schedule', 'Esta execução já terminou: nada a cancelar. Os dados foram recarregados.'],
                ...$this->problems(),
            ]);
        if ($response instanceof RedirectResponse) {
            return $response;
        }

        return back()->with('success', $response->json('state') === 'cancel_requested'
            ? 'Cancelamento pedido: a execução em curso para entre etapas e o SERVER confirma. Nada já recebido é apagado.'
            : 'Execução cancelada no SERVER. Nada já recebido é apagado.');
    }

    public function storeWindow(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $built = $this->windowBody($request, false);
        if ($built instanceof RedirectResponse) {
            return $built;
        }
        [$body, $input] = $built;
        $response = $this->mutateV4($request, $api, 'POST', $this->base($organizationId).'/change-windows', $body, ['Idempotency-Key' => $input['idempotency_key']], 'window', self::WINDOW_FIELDS, $this->windowProblems());

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Janela criada no SERVER. Ela só sinaliza mudanças fora do horário: não impede nada.');
    }

    public function updateWindow(Request $request, string $organizationId, string $windowId, ServerApi $api): RedirectResponse
    {
        $built = $this->windowBody($request, true);
        if ($built instanceof RedirectResponse) {
            return $built;
        }
        [$body, $input] = $built;
        $response = $this->mutateV4($request, $api, 'PUT', $this->base($organizationId).'/change-windows/'.rawurlencode($windowId), $body, [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'window', self::WINDOW_FIELDS, $this->windowProblems());

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Janela atualizada no SERVER (nova revisão).');
    }

    public function destroyWindow(Request $request, string $organizationId, string $windowId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['revision' => ['required', 'integer', 'min:1'], 'confirm' => ['accepted'], 'idempotency_key' => self::idempotencyKeyRules()]);
        $response = $this->mutateV4($request, $api, 'DELETE', $this->base($organizationId).'/change-windows/'.rawurlencode($windowId), null, [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'window', [], $this->windowProblems());

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Janela removida no SERVER. O histórico dela continua.');
    }

    private function act(Request $request, ServerApi $api, string $organizationId, string $scheduleId, string $action, string $message, bool $ifMatch = true, bool $renew = false): RedirectResponse
    {
        $input = $request->validate(['revision' => [$ifMatch ? 'required' : 'nullable', 'integer', 'min:1'], 'idempotency_key' => self::idempotencyKeyRules(), 'valid_days' => ['nullable', 'integer', 'between:1,365']]);
        $body = $renew && ($input['valid_days'] ?? null) !== null ? ['valid_for_seconds' => (int) $input['valid_days'] * 86400] : null;
        $response = $this->mutateV4($request, $api, 'POST', $this->base($organizationId).'/schedules/'.rawurlencode($scheduleId).'/'.$action, $body,
            ($ifMatch ? ['If-Match' => '"'.$input['revision'].'"'] : []) + ['Idempotency-Key' => $input['idempotency_key']], 'schedule', ['valid_for_seconds' => 'valid_days'], $this->problems());

        return $response instanceof RedirectResponse ? $response : back()->with('success', $message);
    }

    /** @return array{0:array<string,mixed>,1:array<string,mixed>}|RedirectResponse */
    private function scheduleBody(Request $request, bool $replacing): array|RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'name' => ['required', 'string', 'max:120'], 'kind' => ['required', 'in:config,facts,policy_evaluation'],
            'model_sha256' => ['required_unless:kind,policy_evaluation', 'nullable', 'string', 'regex:/^[0-9a-f]{64}$/D'],
            'policy_id' => ['nullable', 'string', 'regex:/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D'],
            'target_kind' => ['required_unless:kind,policy_evaluation', 'nullable', 'in:asset,filter'], 'asset_id' => ['nullable', 'string', 'regex:/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D'],
            'site_id' => ['nullable', 'string', 'max:64'], 'tag' => ['nullable', 'string', 'max:64'], 'model' => ['nullable', 'string', 'max:120'],
            'cadence_type' => ['required', 'in:cron,interval'], 'expression' => ['required_if:cadence_type,cron', 'nullable', 'string', 'max:128'],
            'time_zone' => ['required_if:cadence_type,cron', 'nullable', 'string', 'max:64'], 'seconds' => ['required_if:cadence_type,interval', 'nullable', 'integer', 'between:60,31622400'],
            'valid_days' => ['required', 'integer', 'between:1,365'], 'revision' => [$replacing ? 'required' : 'nullable', 'integer', 'min:1'], 'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();
        $body = ['name' => $input['name'], 'kind' => $input['kind'], 'valid_for_seconds' => (int) $input['valid_days'] * 86400,
            'cadence' => $input['cadence_type'] === 'cron' ? ['type' => 'cron', 'expression' => $input['expression'], 'time_zone' => $input['time_zone']] : ['type' => 'interval', 'seconds' => (int) $input['seconds']]];
        if ($input['kind'] === 'policy_evaluation') {
            if (($input['policy_id'] ?? '') !== '') {
                $body['policy_id'] = $input['policy_id'];
            }
        } else {
            $body['model_sha256'] = $input['model_sha256'];
            if ($input['target_kind'] === 'asset') {
                if (($input['asset_id'] ?? '') === '') {
                    return back()->withErrors(['target' => 'Escolha o dispositivo.']);
                }
                $body['asset_id'] = $input['asset_id'];
            } else {
                $filter = array_filter(['site_id' => $input['site_id'] ?? null, 'tag' => $input['tag'] ?? null, 'model' => $input['model'] ?? null], fn ($v) => is_string($v) && $v !== '');
                if ($filter === []) {
                    return back()->withErrors(['target' => 'Informe ao menos um critério do filtro (site, etiqueta ou modelo).']);
                }
                $body['filter'] = $filter;
            }
        }

        return [$body, $input];
    }

    /** @return array{0:array<string,mixed>,1:array<string,mixed>}|RedirectResponse */
    private function windowBody(Request $request, bool $replacing): array|RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'name' => ['required', 'string', 'max:120'], 'enabled' => ['required', 'boolean'], 'scope_kind' => ['required', 'in:all,tags_any,sites,assets'],
            'scope_values' => ['nullable', 'string', 'max:6500'], 'cron' => ['required', 'string', 'min:9', 'max:128'], 'time_zone' => ['required', 'string', 'max:64'],
            'duration_minutes' => ['required', 'integer', 'between:1,10080'], 'revision' => [$replacing ? 'required' : 'nullable', 'integer', 'min:1'], 'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();
        $values = array_values(array_unique(array_filter(array_map('trim', preg_split('/[\s,;]+/', (string) ($input['scope_values'] ?? '')) ?: []), fn (string $v): bool => $v !== '')));
        if ($input['scope_kind'] !== 'all' && ($values === [] || count($values) > 100)) {
            return back()->withErrors(['scope' => 'Informe de 1 a 100 valores para este escopo.']);
        }

        return [['name' => $input['name'], 'scope' => ['kind' => $input['scope_kind']] + ($input['scope_kind'] === 'all' ? [] : ['values' => $values]), 'cron' => $input['cron'],
            'time_zone' => $input['time_zone'], 'duration_minutes' => (int) $input['duration_minutes'], 'enabled' => (bool) $input['enabled']], $input];
    }

    /** @return array<int|string,array{0:string,1:string}|\Closure> */
    private function windowProblems(): array
    {
        return [
            'too_many_windows' => ['window', 'A organização já tem 200 janelas, o limite provisório. Remova uma antes.'],
            'window_removed' => ['window', 'Esta janela foi removida: a remoção é final.'],
            'status:412' => ['window', 'A janela mudou desde a leitura. Os dados foram recarregados; revise e repita.'],
            'status:428' => ['window', 'A janela mudou desde a leitura. Os dados foram recarregados; revise e repita.'],
            'status:403' => ['window', 'Só administradores da organização gerenciam janelas de mudança. O SERVER recusou.'],
            'status:404' => ['window', 'Organização ou janela não encontrada.'],
            'status:409' => ['window', 'A chave de operação foi reutilizada com outros dados, ou o estado mudou. Recarregue e tente de novo.'],
            'status:413' => ['window', 'O conteúdo enviado é grande demais.'],
        ];
    }

    /** @return array<int|string,array{0:string,1:string}|\Closure> */
    private function problems(): array
    {
        return [
            'authorization_too_long' => fn ($r): array => ['valid_days', 'A validade passa do máximo da organização'.(is_int($r->json('max_authorization_seconds')) ? ' ('.intdiv($r->json('max_authorization_seconds'), 86400).' dias)' : '').'.'],
            'authorization_expired' => ['schedule', 'A autorização desta agenda venceu. Retome informando uma nova validade (é uma nova autorização sua) ou crie outra agenda.'],
            'schedule_paused' => ['schedule', 'A agenda está pausada: retome-a antes.'],
            'schedule_removed' => ['schedule', 'Esta agenda foi removida: a remoção é final.'],
            'execution_open' => ['schedule', 'Já há uma execução em aberto desta agenda. Aguarde terminar ou cancele-a.'],
            'organization_suspended' => ['schedule', 'A organização está suspensa: nada executa.'],
            'nothing_to_collect' => ['schedule', 'Todos os dispositivos do alvo já têm uma coleta em aberto. Nada foi criado.'],
            'batch_too_large' => ['schedule', 'O alvo tem dispositivos demais para uma execução só (limite de 200). Nada foi criado.'],
            'no_assets_match' => ['schedule', 'O alvo da agenda não casa com nenhum dispositivo. Nada foi criado.'],
            'legacy_status_schedule' => ['schedule', 'Agenda de status (legado) só se altera pela tela própria dela.'],
            'managed_by_policy' => ['schedule', 'Esta agenda é gerida pela política (ela mantém a frequência): edite a política. Pausar é permitido.'],
            'too_many_schedules' => ['schedule', 'A organização atingiu o limite de agendas (300, contadas as removidas dos últimos 60 dias).'],
            'too_many_models' => ['schedule', 'Há modelos distintos demais nas agendas ativas (limite de 16).'],
            'too_many_time_zones' => ['schedule', 'Há fusos distintos demais nas agendas ativas (limite de 16).'],
            'model_not_found' => ['model_sha256', 'O modelo escolhido não existe mais no SERVER. Reabra o diálogo e escolha outro.'],
            'asset_not_found' => ['target', 'O dispositivo escolhido não existe nesta organização.'],
            'policy_not_found' => ['policy_id', 'A política escolhida não existe ou não está ativa.'],
            'flow_not_collectable' => ['model_sha256', 'O modelo escolhido não coleta este tipo de dado.'],
            'no_collect_flow' => ['model_sha256', 'O modelo escolhido não tem fluxo de coleta.'],
            'status:412' => ['schedule', 'A agenda mudou desde a leitura. Os dados foram recarregados; revise e repita.'],
            'status:428' => ['schedule', 'A agenda mudou desde a leitura. Os dados foram recarregados; revise e repita.'],
            'status:403' => ['schedule', 'O SERVER recusou: criar, retomar ou executar uma agenda exige papel de administrador E a sua própria permissão de coleta (dada por OUTRO administrador) que cubra todos os dispositivos do alvo.'],
            'status:404' => ['schedule', 'Organização, agenda ou execução não encontrada.'],
            'status:409' => ['schedule', 'A chave de operação foi reutilizada com outros dados, ou o estado mudou. Recarregue e tente de novo.'],
            'status:413' => ['schedule', 'O conteúdo enviado é grande demais.'],
        ];
    }

    /**
     * @param  array<string,string>  $spec
     * @return array{state:string,data:list<array<string,mixed>>,nextCursor:?string,retryAfter:?int}
     */
    private function list(ServerApi $api, string $token, string $path, array $spec, ?callable $reduce = null): array
    {
        $read = OpsRead::get($api, $token, $path);
        $rows = $read['state'] === 'ready' ? OpsRead::rows($read['json']['data'] ?? null, $spec, $reduce) : null;
        $state = $read['state'] === 'ready' && $rows === null ? 'unavailable' : $read['state'];
        $next = $read['json']['next_cursor'] ?? null;
        $rows = array_map(fn (array $r): array => $this->tidy($r), $rows ?? []);

        return ['state' => $state, 'data' => $state === 'ready' ? $rows : [], 'nextCursor' => $state === 'ready' && is_string($next) && $next !== '' ? $next : null, 'retryAfter' => $read['retryAfter']];
    }

    /**
     * Janela com o escopo reduzido a `kind` (vocabulário fechado) e `values` (textos curtos); forma inesperada invalida a lista.
     *
     * @param  array<string,mixed>  $window
     * @return array<string,mixed>|null
     */
    private function window(array $window): ?array
    {
        $scope = $window['scope'];
        $kind = $scope['kind'] ?? null;
        if (! is_string($kind) || ! in_array($kind, ['all', 'tags_any', 'sites', 'assets'], true)) {
            return null;
        }
        $values = OpsRead::strings($scope['values'] ?? [], 100, 200);

        return $values === null ? null : ['scope' => ['kind' => $kind] + ($values === [] ? [] : ['values' => $values])] + $window;
    }

    /** @param array<string,mixed> $row */
    private function tidy(array $row): array
    {
        foreach (['target', 'cadence', 'authorization', 'result'] as $key) {
            if (array_key_exists($key, $row) && is_array($row[$key])) {
                $row[$key] = $this->shallow($row[$key]);
            }
        }

        return $row;
    }

    /** @return array<string,mixed> um nível de escalares (e um subnível, o filtro do alvo): dado do SERVER, nunca HTML. */
    private function shallow(array $value, int $depth = 0): array
    {
        $out = [];
        foreach (array_slice($value, 0, 24, true) as $key => $item) {
            if (! is_string($key)) {
                continue;
            }
            if (is_scalar($item) || $item === null) {
                $out[$key] = is_string($item) ? mb_substr($item, 0, 200) : $item;
            } elseif (is_array($item) && $depth === 0 && ! array_is_list($item)) {
                $out[$key] = $this->shallow($item, 1);
            }
        }

        return $out;
    }

    /** @return array<string,mixed> */
    private function pickers(ServerApi $api, string $token, string $base): array
    {
        $one = function (string $path, array $spec) use ($api, $token): array {
            $read = OpsRead::get($api, $token, $path);
            $rows = $read['state'] === 'ready' ? OpsRead::rows($read['json']['data'] ?? null, $spec) : null;

            return ['state' => $rows === null ? ($read['state'] === 'ready' ? 'unavailable' : $read['state']) : 'ready', 'data' => $rows ?? [], 'truncated' => $rows !== null && is_string($read['json']['next_cursor'] ?? null) && $read['json']['next_cursor'] !== ''];
        };

        return [
            'assets' => $one($base.'/assets?limit=100', ['id' => 's', 'hostname' => '?s', 'display_name' => '?s']),
            'sites' => $one($base.'/sites?limit=100', ['id' => 's', 'name' => 's']),
            'models' => $one('/api/v1/models?limit=100', ['model_sha256' => 's', 'model_id' => 's', 'version' => 'i', 'vendor' => '?s', 'platform' => '?s']),
            'policies' => $one($base.'/policies?limit=100', ['id' => 's', 'name' => 's']),
        ];
    }

    private function base(string $organizationId): string
    {
        return '/api/v1/organizations/'.rawurlencode($organizationId);
    }
}
