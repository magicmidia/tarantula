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
 * Alertas (04-T8/T14). A WEB só mostra e envia: estado, silêncio, teto de 7/30 dias, resolução manual e capacidade são decididos pelo
 * SERVER (a tela esconde o que a capacidade já negaria, sem ser a barreira). O fim do silêncio é calculado aqui só como "agora + N
 * horas" e o SERVER confere contra o relógio central (`out_of_range`). Tipo sem fonte real aparece como indisponível, com o motivo.
 */
class AlertController extends Controller
{
    use SendsV4Mutations;

    private const PAGE = 25;

    private const STATES = ['open', 'acknowledged', 'resolved'];

    private const SEVERITIES = ['critical', 'medium', 'low'];

    private const SILENCE_HOURS = [1, 4, 24, 72, 168, 336, 720];

    private const ALERT = [
        'id' => 's', 'type' => 's', 'severity' => 's', 'state' => 's', 'subject' => 'a', 'detail' => '?a', 'first_seen_at_unix_seconds' => 'i',
        'last_seen_at_unix_seconds' => 'i', 'occurrences' => 'i', 'acknowledged_by' => '?s', 'acknowledged_at_unix_seconds' => '?i',
        'silenced_until_unix_seconds' => '?i', 'silenced_by' => '?s', 'resolved_at_unix_seconds' => '?i', 'resolution' => '?s', 'resolved_by' => '?s',
        'recurrence_of' => '?s', 'resolution_mode' => 's', 'revision' => 'i',
    ];

    private const SETTING = [
        'type' => 's', 'severity' => 's', 'resolution' => 's', 'never_disabled' => 'b', 'enabled' => 'b', 'unit' => '?s', 'threshold' => '?i',
        'default_threshold' => '?i', 'min_threshold' => '?i', 'max_threshold' => '?i', 'availability' => 's', 'unavailable_reason' => '?s',
    ];

    public function index(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $filters = [
            'state' => OpsRead::oneOf($request->query('state'), self::STATES) ?? 'open', 'severity' => OpsRead::oneOf($request->query('severity'), self::SEVERITIES),
            'type' => is_string($request->query('type')) && preg_match('/^[a-z0-9_]{1,64}$/D', $request->query('type')) === 1 ? $request->query('type') : null,
            'silenced' => $request->query('silenced') === '1' ? '1' : null,
        ];
        $cursor = OpsRead::cursor($request->query('cursor'));
        $query = ['limit' => self::PAGE] + array_filter($filters, fn ($v) => $v !== null) + ($cursor !== null ? ['cursor' => $cursor] : []);
        if (isset($query['silenced'])) {
            $query['silenced'] = 'true';
        }
        $read = OpsRead::get($api, $token, $this->base($organizationId).'/alerts?'.http_build_query($query));
        if ($read['state'] === 'expired') {
            return $this->expired($request);
        }
        $page = ['state' => $read['state'], 'data' => [], 'nextCursor' => null, 'counts' => null, 'retryAfter' => $read['retryAfter']];
        if ($read['state'] === 'ready') {
            $rows = OpsRead::rows($read['json']['data'] ?? null, self::ALERT, $this->alert(...));
            $counts = $this->counts($read['json']['counts'] ?? null);
            if ($rows === null || $counts === null) {
                $page['state'] = 'unavailable';
            } else {
                $next = $read['json']['next_cursor'] ?? null;
                $page = ['state' => 'ready', 'data' => $rows, 'nextCursor' => is_string($next) && $next !== '' ? $next : null, 'counts' => $counts, 'retryAfter' => null];
            }
        }
        if ($page['state'] === 'not_found') {
            abort(404);
        }

        return Inertia::render('Alerts/Index', $this->shell($request, $organizationId, $api) + [
            'page' => $page, 'filters' => $filters, 'cursor' => $cursor, 'success' => $request->session()->get('success'),
        ]);
    }

    public function show(Request $request, string $organizationId, string $alertId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $read = OpsRead::get($api, $token, $this->base($organizationId).'/alerts/'.rawurlencode($alertId));
        if ($read['state'] === 'expired') {
            return $this->expired($request);
        }
        $alert = null;
        $state = $read['state'];
        if ($state === 'ready') {
            $alert = OpsRead::pick($read['json'], self::ALERT + ['events' => 'a']);
            $events = $alert === null ? null : OpsRead::rows($alert['events'], ['id' => 'i', 'event' => 's', 'actor_user_id' => '?s', 'detail' => '?a', 'at_unix_seconds' => 'i']);
            $shown = $alert === null ? null : $this->alert($alert);
            if ($shown === null || $events === null) {
                $state = 'unavailable';
                $alert = null;
            } else {
                $alert = $shown + ['events' => array_map(fn (array $e): array => ['detail' => $this->scalars($e['detail'] ?? [])] + $e, $events)];
            }
        }

        return Inertia::render('Alerts/Show', $this->shell($request, $organizationId, $api) + [
            'state' => $state, 'alert' => $alert, 'success' => $request->session()->get('success'),
        ]);
    }

    public function acknowledge(Request $request, string $organizationId, string $alertId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['revision' => ['required', 'integer', 'min:1'], 'idempotency_key' => self::idempotencyKeyRules()]);
        $response = $this->transition($request, $api, $organizationId, $alertId, 'acknowledge', null, $input);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Alerta reconhecido no SERVER. Reconhecer não resolve nem silencia.');
    }

    public function silence(Request $request, string $organizationId, string $alertId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['revision' => ['required', 'integer', 'min:1'], 'hours' => ['required', 'integer', 'in:'.implode(',', self::SILENCE_HOURS)],
            'idempotency_key' => self::idempotencyKeyRules()]);
        $response = $this->transition($request, $api, $organizationId, $alertId, 'silence', ['until_unix_seconds' => $this->silenceUntil($request, $input['idempotency_key'], (int) $input['hours'])], $input);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Alerta silenciado no SERVER: só as notificações param; o alerta continua na lista e se resolve sozinho se a condição passar.');
    }

    /**
     * Fim do silêncio = agora + horas pelo relógio da WEB, FIXADO por chave de idempotência: repetir depois de um resultado incerto manda a
     * mesma chave com o corpo idêntico (senão o SERVER responde 409 "chave reutilizada com outros dados"). A fixação vale só para a mesma
     * duração e enquanto ainda restar mais de 1 min; fora disso nasce um fim novo, a partir de agora.
     */
    private function silenceUntil(Request $request, string $key, int $hours): int
    {
        $pins = (array) $request->session()->get('silence_pins', []);
        $pin = $pins[$key] ?? null;
        if (is_array($pin) && ($pin['hours'] ?? null) === $hours && is_int($pin['until'] ?? null) && $pin['until'] > now()->getTimestamp() + 60) {
            return $pin['until'];
        }
        $until = now()->getTimestamp() + $hours * 3600;
        $pins[$key] = ['hours' => $hours, 'until' => $until];
        $request->session()->put('silence_pins', array_slice($pins, -8, null, true));

        return $until;
    }

    public function resolve(Request $request, string $organizationId, string $alertId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['revision' => ['required', 'integer', 'min:1'], 'confirm' => ['accepted'], 'idempotency_key' => self::idempotencyKeyRules()]);
        $response = $this->transition($request, $api, $organizationId, $alertId, 'resolve', null, $input);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Alerta resolvido à mão no SERVER. A resolução é final.');
    }

    public function settings(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $read = OpsRead::get($api, $token, $this->base($organizationId).'/alert-settings');
        if ($read['state'] === 'expired') {
            return $this->expired($request);
        }
        $state = $read['state'];
        $settings = [];
        $revision = null;
        if ($state === 'ready') {
            $rows = OpsRead::rows($read['json']['settings'] ?? null, self::SETTING);
            $revision = $read['json']['revision'] ?? null;
            if ($rows === null || ! is_int($revision)) {
                $state = 'unavailable';
            } else {
                $settings = $rows;
            }
        }

        return Inertia::render('Alerts/Settings', $this->shell($request, $organizationId, $api) + [
            'state' => $state, 'settings' => $settings, 'revision' => $revision, 'success' => $request->session()->get('success'),
        ]);
    }

    public function updateSettings(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'revision' => ['required', 'integer', 'min:1'], 'idempotency_key' => self::idempotencyKeyRules(),
            'changes' => ['required', 'array', 'min:1', 'max:64'], 'changes.*.type' => ['required', 'string', 'regex:/^[a-z0-9_]{1,64}$/D'],
            'changes.*.enabled' => ['sometimes', 'boolean'], 'changes.*.threshold' => ['sometimes', 'nullable', 'integer', 'min:0'],
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();
        $changes = array_map(function (array $c): array {
            $row = ['type' => $c['type']];
            if (array_key_exists('enabled', $c)) {
                $row['enabled'] = (bool) $c['enabled'];
            }
            if (array_key_exists('threshold', $c)) {
                $row['threshold'] = $c['threshold'] === null ? null : (int) $c['threshold'];
            }

            return $row;
        }, $input['changes']);

        $response = $this->mutateV4($request, $api, 'PUT', $this->base($organizationId).'/alert-settings', ['settings' => $changes], [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'settings', ['threshold' => 'settings', 'settings' => 'settings', 'type' => 'settings'], [
            'alert_type_required' => ['settings', 'Os tipos de segurança (com estrela) nunca se desligam. Nada foi alterado.'],
            'status:403' => ['settings', 'Só administradores da organização mudam os limiares. O SERVER recusou.'],
            'status:404' => ['settings', 'Organização não encontrada.'],
            'status:412' => ['revision', 'A configuração mudou desde a leitura. Os dados foram recarregados; revise e repita.'],
            'status:428' => ['revision', 'A configuração mudou desde a leitura. Os dados foram recarregados; revise e repita.'],
            'status:413' => ['settings', 'O conteúdo enviado é grande demais.'],
        ]);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Configuração de alertas salva no SERVER. Um tipo desligado deixa de levantar alertas novos e os abertos fecham na próxima leitura.');
    }

    /**
     * @param  array<string,mixed>|null  $body
     * @param  array<string,mixed>  $input
     */
    private function transition(Request $request, ServerApi $api, string $organizationId, string $alertId, string $action, ?array $body, array $input): mixed
    {
        return $this->mutateV4($request, $api, 'POST', $this->base($organizationId).'/alerts/'.rawurlencode($alertId).'/'.$action, $body, [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'alert', ['until_unix_seconds' => 'hours'], [
            'alert_invalid_transition' => ['alert', 'O alerta já mudou de estado (talvez outra pessoa o tenha reconhecido ou ele tenha sido resolvido). Os dados foram recarregados.'],
            'resolution_automatic' => ['alert', 'Este tipo de alerta se resolve sozinho quando a condição passa: ninguém o resolve à mão.'],
            'status:403' => ['alert', 'Sua conta não pode reconhecer, silenciar ou resolver alertas nesta organização (leitor só consulta). O SERVER recusou.'],
            'status:404' => ['alert', 'Alerta não encontrado nesta organização.'],
            'status:409' => ['alert', 'A chave de operação foi reutilizada com outros dados, ou o estado mudou. Recarregue e tente de novo.'],
            'status:412' => ['alert', 'O alerta mudou desde a leitura. Os dados foram recarregados; revise e repita.'],
            'status:428' => ['alert', 'O alerta mudou desde a leitura. Os dados foram recarregados; revise e repita.'],
            'status:413' => ['alert', 'O conteúdo enviado é grande demais.'],
        ]);
    }

    /**
     * Alerta reduzido; `subject` fora da forma conhecida invalida o item (null): nunca vira "organização" por omissão.
     *
     * @param  array<string,mixed>  $alert
     */
    private function alert(array $alert): ?array
    {
        $subject = OpsRead::pick($alert['subject'], ['kind' => 's', 'id' => 's', 'hostname' => '?s']);
        if ($subject === null) {
            return null;
        }

        return ['subject' => $subject, 'detail' => $this->scalars($alert['detail'] ?? [])] + array_diff_key($alert, ['events' => 1]);
    }

    /**
     * `detail` e `events[].detail` são códigos e números; só valores simples passam e o tamanho é limitado (dado do SERVER, nunca HTML).
     *
     * @return array<string,scalar|null>
     */
    private function scalars(mixed $detail): array
    {
        $result = [];
        foreach (is_array($detail) ? array_slice($detail, 0, 32, true) : [] as $key => $value) {
            if (is_string($key) && (is_scalar($value) || $value === null)) {
                $result[mb_substr($key, 0, 64)] = is_string($value) ? mb_substr($value, 0, 200) : $value;
            }
        }

        return $result;
    }

    /** @return array<string,mixed>|null */
    private function counts(mixed $counts): ?array
    {
        if (! is_array($counts) || ! is_int($counts['silenced'] ?? null)) {
            return null;
        }
        $result = ['silenced' => $counts['silenced']];
        foreach (self::STATES as $state) {
            $one = OpsRead::pick($counts[$state] ?? null, ['critical' => 'i', 'medium' => 'i', 'low' => 'i', 'total' => 'i']);
            if ($one === null) {
                return null;
            }
            $result[$state] = $one;
        }

        return $result;
    }

    /** @return array<string,mixed> */
    private function shell(Request $request, string $organizationId, ServerApi $api): array
    {
        $user = $request->session()->get('server_user');
        $token = (string) $request->session()->get('server_token');

        return ['user' => $user, 'serverState' => 'ready', 'organizationId' => $organizationId, 'caps' => OpsRead::caps($api, $token, $organizationId, is_array($user) ? $user : null)];
    }

    private function base(string $organizationId): string
    {
        return '/api/v1/organizations/'.rawurlencode($organizationId);
    }
}
