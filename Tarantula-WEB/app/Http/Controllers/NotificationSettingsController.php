<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\SendsV4Mutations;
use App\Services\ServerApi;
use App\Support\CredentialList;
use App\Support\OpsRead;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Configurações > Notificações (04-T9/T14): canais (e-mail, webhook), regras e entregas, só para administradores (`notification.manage`).
 * O canal nunca carrega segredo: o segredo do webhook é um perfil de credencial de finalidade `notification`, só escolhido aqui. Para o
 * navegador vai só o HOST do webhook (o caminho de um webhook do Slack é o segredo). Quem pode, quais destinos são alcançáveis e o
 * reenvio de `dead` são decisões do SERVER; o teste devolve `ok` ou um código fixo, sem detalhe de rede.
 */
class NotificationSettingsController extends Controller
{
    use SendsV4Mutations;

    private const SEVERITIES = ['critical', 'medium', 'low'];

    private const DELIVERY_STATES = ['pending', 'sending', 'retry', 'delivered', 'dead', 'suppressed'];

    private const PAGE = 20;

    private const CHANNEL = ['id' => 's', 'name' => 's', 'enabled' => 'b', 'kind' => 's', 'revision' => 'i', 'webhook' => '?a', 'email' => '?a'];

    private const RULE = ['id' => 's', 'name' => 's', 'channel_ids' => 'a', 'alert_types' => 'm', 'min_severity' => 's', 'mode' => 's', 'enabled' => 'b', 'revision' => 'i'];

    private const DELIVERY = ['id' => 's', 'channel_id' => 's', 'alert_id' => '?s', 'event' => 's', 'state' => 's', 'attempts' => 'i', 'last_error' => '?s', 'manual_of' => '?s',
        'created_at_unix_seconds' => 'i', 'delivered_at_unix_seconds' => '?i', 'next_attempt_at_unix_seconds' => 'i'];

    private const CHANNEL_FIELDS = ['name' => 'name', 'webhook.url' => 'url', 'webhook.format' => 'format', 'webhook.credential_profile_id' => 'credential_profile_id',
        'email.to' => 'to', 'email.subject_prefix' => 'subject_prefix', 'kind' => 'kind', 'enabled' => 'enabled'];

    private const RULE_FIELDS = ['name' => 'name', 'channel_ids' => 'channel_ids', 'alert_types' => 'alert_types', 'min_severity' => 'min_severity', 'mode' => 'mode', 'enabled' => 'enabled'];

    public function show(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $user = $request->session()->get('server_user');
        $base = $this->base($organizationId);
        $channels = $this->list($api, $token, $base.'/notification-channels', self::CHANNEL);
        if ($channels['state'] === 'expired') {
            return $this->expired($request);
        }
        if ($channels['state'] === 'not_found') {
            abort(404);
        }
        $filter = OpsRead::oneOf($request->query('state'), self::DELIVERY_STATES);
        $channelFilter = $request->query('channel');
        $channelFilter = is_string($channelFilter) && preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D', $channelFilter) === 1 ? $channelFilter : null;
        $cursor = OpsRead::cursor($request->query('cursor'));
        $query = ['limit' => self::PAGE] + array_filter(['state' => $filter, 'channel' => $channelFilter, 'cursor' => $cursor], fn ($v) => $v !== null);
        $rules = $channels['state'] === 'forbidden' ? $channels : $this->list($api, $token, $base.'/notification-rules', self::RULE, $this->rule(...));
        $deliveries = $channels['state'] === 'forbidden' ? $channels : $this->list($api, $token, $base.'/notification-deliveries?'.http_build_query($query), self::DELIVERY);
        $profiles = $channels['state'] === 'ready' ? CredentialList::load($api, $token, $organizationId, maxPages: 3) : ['status' => 'unavailable', 'data' => [], 'truncated' => false];
        if ($profiles['status'] === 'expired' || $rules['state'] === 'expired' || $deliveries['state'] === 'expired') {
            return $this->expired($request);
        }

        $global = (bool) (is_array($user) ? ($user['is_global_administrator'] ?? false) : false);
        $destinations = $global && $channels['state'] === 'ready' ? OpsRead::get($api, $token, '/api/v1/notification-destinations') : null;

        return Inertia::render('Settings/Notifications', [
            'user' => $user, 'serverState' => 'ready', 'organizationId' => $organizationId,
            'channels' => $this->channels($channels), 'rules' => $rules, 'deliveries' => $deliveries,
            'profiles' => ['state' => $profiles['status'] === 'ready' ? 'ready' : 'unavailable', 'truncated' => $profiles['truncated'],
                'data' => $profiles['status'] === 'ready' ? $this->notificationProfiles($profiles['data']) : []],
            // Só o administrador global lê a lista de destinos da instalação: aos demais, a tela não afirma nada sobre ela.
            'destinations' => ['global' => $global, 'empty' => $destinations !== null && $destinations['state'] === 'ready' && ($destinations['json']['data'] ?? null) === []],
            'filters' => ['state' => $filter, 'channel' => $channelFilter], 'success' => $request->session()->get('success'), 'channelTest' => $request->session()->get('channelTest'),
        ]);
    }

    public function storeChannel(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $built = $this->channelBody($request, false);
        if ($built instanceof RedirectResponse) {
            return $built;
        }
        [$body, $input] = $built;
        $response = $this->mutateV4($request, $api, 'POST', $this->base($organizationId).'/notification-channels', $body, ['Idempotency-Key' => $input['idempotency_key']], 'channel', self::CHANNEL_FIELDS, [
            'channel_name_exists' => ['name', 'Já existe um canal com este nome (maiúsculas e minúsculas não diferenciam).'],
            'channel_limit_reached' => ['channel', 'A organização já tem 20 canais, o limite. Apague um antes de criar outro.'],
            ...$this->problems('canal'),
        ]);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Canal criado no SERVER. Use “Testar” para conferir se o destino é alcançável.');
    }

    public function updateChannel(Request $request, string $organizationId, string $channelId, ServerApi $api): RedirectResponse
    {
        $built = $this->channelBody($request, true);
        if ($built instanceof RedirectResponse) {
            return $built;
        }
        [$body, $input] = $built;
        if (($body['webhook'] ?? null) !== null && $body['webhook']['url'] === null) {
            // PUT é substituição completa e a tela só conhece o host: sem endereço novo a WEB relê o canal no SERVER e reaproveita o endereço
            // inteiro, que nunca passa pelo navegador.
            $read = OpsRead::get($api, (string) $request->session()->get('server_token'), $this->base($organizationId).'/notification-channels/'.rawurlencode($channelId));
            if ($read['state'] === 'expired') {
                return $this->expired($request);
            }
            $current = $read['state'] === 'ready' && ($read['json']['kind'] ?? null) === 'webhook' && is_string($read['json']['webhook']['url'] ?? null) ? $read['json']['webhook']['url'] : null;
            if ($current === null) {
                return back()->withErrors(['url' => 'Não foi possível reaproveitar o endereço atual do canal: informe o endereço completo.']);
            }
            $body['webhook']['url'] = $current;
        }
        $response = $this->mutateV4($request, $api, 'PUT', $this->base($organizationId).'/notification-channels/'.rawurlencode($channelId), $body, [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'channel', self::CHANNEL_FIELDS, [
            'channel_name_exists' => ['name', 'Já existe um canal com este nome (maiúsculas e minúsculas não diferenciam).'],
            ...$this->stale('canal'), ...$this->problems('canal'),
        ]);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Canal atualizado no SERVER.');
    }

    public function destroyChannel(Request $request, string $organizationId, string $channelId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['revision' => ['required', 'integer', 'min:1'], 'confirm' => ['accepted'], 'idempotency_key' => self::idempotencyKeyRules()]);
        $response = $this->mutateV4($request, $api, 'DELETE', $this->base($organizationId).'/notification-channels/'.rawurlencode($channelId), null, [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'channel', [], [
            'channel_in_use' => ['channel', 'Uma regra ainda envia para este canal. Remova-o da regra (ou apague a regra) antes.'],
            ...$this->stale('canal'), ...$this->problems('canal'),
        ], sameKey: false);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Canal apagado no SERVER, com as entregas dele.');
    }

    /** Mensagem de teste pelo MESMO caminho de uma entrega. Só `ok` ou um código fixo: o SERVER não diz o que a rede respondeu. */
    public function testChannel(Request $request, string $organizationId, string $channelId, ServerApi $api): RedirectResponse
    {
        $response = $this->mutateV4($request, $api, 'POST', $this->base($organizationId).'/notification-channels/'.rawurlencode($channelId).'/test', null, [], 'test', [], [
            'remote_unreachable' => ['test', 'Não foi possível entregar: o destino não respondeu como esperado (inalcançável, endereço bloqueado, certificado ou recusa). O SERVER não detalha a rede.'],
            'destination_not_allowed' => ['test', 'O host deste webhook não está na lista de destinos da instalação. Peça ao administrador global para liberá-lo; nada foi enviado.'],
            'credential_unavailable' => ['test', 'O perfil de credencial do canal não está disponível (removido, vencido ou de outra finalidade). Nada foi enviado.'],
            'smtp_not_configured' => ['test', 'O SERVER não tem e-mail (SMTP) configurado: nada foi enviado.'],
            'notification_busy' => ['test', 'O SERVER está com testes demais em andamento. Tente de novo em instantes.'],
            'notification_test_rate_limited' => ['test', 'Testes demais em pouco tempo (limite de 6 por minuto na organização). Aguarde um minuto.'],
            'status:429' => ['test', 'Testes demais em pouco tempo (limite de 6 por minuto na organização). Aguarde um minuto.'],
            'status:502' => ['test', 'Não foi possível entregar: o destino não respondeu como esperado. O SERVER não detalha a rede.'],
            ...$this->problems('canal'),
        ], sameKey: false);
        if ($response instanceof RedirectResponse) {
            return $response;
        }
        if ($response->json('result') !== 'ok') {
            return $this->uncertain('test', sameKey: false);
        }

        return back()->with('channelTest', ['channel_id' => $channelId, 'ok' => true]);
    }

    public function storeRule(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $built = $this->ruleBody($request);
        if ($built instanceof RedirectResponse) {
            return $built;
        }
        [$body, $input] = $built;
        $response = $this->mutateV4($request, $api, 'POST', $this->base($organizationId).'/notification-rules', $body, ['Idempotency-Key' => $input['idempotency_key']], 'rule', self::RULE_FIELDS, [
            'rule_name_exists' => ['name', 'Já existe uma regra com este nome (maiúsculas e minúsculas não diferenciam).'],
            'rule_limit_reached' => ['rule', 'A organização já tem 100 regras, o limite.'],
            ...$this->problems('regra'),
        ]);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Regra criada no SERVER.');
    }

    public function updateRule(Request $request, string $organizationId, string $ruleId, ServerApi $api): RedirectResponse
    {
        $built = $this->ruleBody($request);
        if ($built instanceof RedirectResponse) {
            return $built;
        }
        [$body, $input] = $built;
        $response = $this->mutateV4($request, $api, 'PUT', $this->base($organizationId).'/notification-rules/'.rawurlencode($ruleId), $body, [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'rule', self::RULE_FIELDS, [
            'rule_name_exists' => ['name', 'Já existe uma regra com este nome (maiúsculas e minúsculas não diferenciam).'],
            ...$this->stale('regra'), ...$this->problems('regra'),
        ]);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Regra atualizada no SERVER.');
    }

    public function destroyRule(Request $request, string $organizationId, string $ruleId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['revision' => ['required', 'integer', 'min:1'], 'confirm' => ['accepted'], 'idempotency_key' => self::idempotencyKeyRules()]);
        $response = $this->mutateV4($request, $api, 'DELETE', $this->base($organizationId).'/notification-rules/'.rawurlencode($ruleId), null, [
            'If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key'],
        ], 'rule', [], [...$this->stale('regra'), ...$this->problems('regra')], sameKey: false);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Regra apagada no SERVER.');
    }

    /** Reenvio de uma entrega `dead`: o SERVER cria uma entrega NOVA (a morta nunca reabre) e passa pelas mesmas regras. */
    public function retryDelivery(Request $request, string $organizationId, string $deliveryId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['confirm' => ['accepted'], 'idempotency_key' => self::idempotencyKeyRules()]);
        $response = $this->mutateV4($request, $api, 'POST', $this->base($organizationId).'/notification-deliveries/'.rawurlencode($deliveryId).'/retry', null, ['Idempotency-Key' => $input['idempotency_key']], 'delivery', [], [
            'delivery_not_dead' => ['delivery', 'Só uma entrega morta (`dead`) é reenviada, e uma por vez. Os dados foram recarregados.'],
            ...$this->problems('entrega'),
        ]);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Reenvio criado no SERVER como uma entrega nova; acompanhe o estado dela na lista.');
    }

    /** @return array{0:array<string,mixed>,1:array<string,mixed>}|RedirectResponse */
    private function channelBody(Request $request, bool $replacing): array|RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'name' => ['required', 'string', 'max:80'], 'enabled' => ['required', 'boolean'], 'kind' => ['required', 'in:webhook,email'],
            'url' => [$replacing ? 'nullable' : 'required_if:kind,webhook', 'nullable', 'string', 'max:300'], 'format' => ['required_if:kind,webhook', 'nullable', 'in:generic,slack_text'],
            'credential_profile_id' => ['required_if:kind,webhook', 'nullable', 'string', 'regex:/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D'],
            'to' => ['required_if:kind,email', 'nullable', 'string', 'max:2500'], 'subject_prefix' => ['nullable', 'string', 'max:40'],
            'revision' => [$replacing ? 'required' : 'nullable', 'integer', 'min:1'], 'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();
        $body = ['schema' => 'tarantula.channel/v1', 'name' => $input['name'], 'enabled' => (bool) $input['enabled'], 'kind' => $input['kind']];
        if ($input['kind'] === 'webhook') {
            $body['webhook'] = ['url' => ($input['url'] ?? '') === '' ? null : $input['url'], 'format' => $input['format'], 'credential_profile_id' => $input['credential_profile_id']];
        } else {
            $to = array_values(array_filter(array_map('trim', preg_split('/[\s,;]+/', (string) $input['to']) ?: []), fn (string $v): bool => $v !== ''));
            $body['email'] = ['to' => $to] + (($input['subject_prefix'] ?? '') !== '' ? ['subject_prefix' => $input['subject_prefix']] : []);
        }

        return [$body, $input];
    }

    /** @return array{0:array<string,mixed>,1:array<string,mixed>}|RedirectResponse */
    private function ruleBody(Request $request): array|RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'name' => ['required', 'string', 'max:80'], 'enabled' => ['required', 'boolean'], 'channel_ids' => ['required', 'array', 'min:1', 'max:5'],
            'channel_ids.*' => ['required', 'string', 'regex:/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D'],
            'all_types' => ['required', 'boolean'], 'alert_types' => ['required_if:all_types,false', 'array', 'max:32'], 'alert_types.*' => ['string', 'regex:/^[a-z0-9_]{1,64}$/D'],
            'min_severity' => ['required', 'in:'.implode(',', self::SEVERITIES)], 'mode' => ['required', 'in:immediate,daily_digest'],
            'revision' => ['nullable', 'integer', 'min:1'], 'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();
        $types = $input['all_types'] ? 'all' : array_values(array_unique($input['alert_types'] ?? []));
        if ($types === []) {
            return back()->withErrors(['alert_types' => 'Escolha ao menos um tipo de alerta ou “todos”.']);
        }

        return [['name' => $input['name'], 'channel_ids' => array_values($input['channel_ids']), 'alert_types' => $types, 'min_severity' => $input['min_severity'],
            'mode' => $input['mode'], 'enabled' => (bool) $input['enabled']], $input];
    }

    /** @return array<string,array{0:string,1:string}> */
    private function stale(string $what): array
    {
        $message = ['revision', "O $what mudou desde a leitura. Os dados foram recarregados; revise e repita a operação."];

        return ['status:412' => $message, 'status:428' => $message];
    }

    /** @return array<string,array{0:string,1:string}> */
    private function problems(string $what): array
    {
        return [
            'status:403' => ['channel', "Só administradores da organização gerenciam notificações ($what). O SERVER recusou."],
            'status:404' => ['channel', "Organização ou $what não encontrado."],
            'status:409' => ['channel', 'A chave de operação foi reutilizada com outros dados, ou o estado mudou. Recarregue a página e tente de novo.'],
            'status:413' => ['channel', 'O conteúdo enviado é grande demais.'],
        ];
    }

    /**
     * @param  array<string,string>  $spec
     * @param  (callable(array<string,mixed>):(array<string,mixed>|null))|null  $reduce
     * @return array{state:string,data:list<array<string,mixed>>,nextCursor:?string,retryAfter:?int}
     */
    private function list(ServerApi $api, string $token, string $path, array $spec, ?callable $reduce = null): array
    {
        $read = OpsRead::get($api, $token, $path);
        $rows = $read['state'] === 'ready' ? OpsRead::rows($read['json']['data'] ?? null, $spec, $reduce) : null;
        $state = $read['state'] === 'ready' && $rows === null ? 'unavailable' : $read['state'];
        $next = $read['json']['next_cursor'] ?? null;

        return ['state' => $state, 'data' => $state === 'ready' ? $rows : [], 'nextCursor' => $state === 'ready' && is_string($next) && $next !== '' ? $next : null, 'retryAfter' => $read['retryAfter']];
    }

    /**
     * Regra com as listas aninhadas reduzidas a textos curtos (`alert_types` é `all` ou lista); forma inesperada invalida a lista.
     *
     * @param  array<string,mixed>  $rule
     * @return array<string,mixed>|null
     */
    private function rule(array $rule): ?array
    {
        $ids = OpsRead::strings($rule['channel_ids'], 5);
        $types = $rule['alert_types'] === 'all' ? 'all' : OpsRead::strings($rule['alert_types'], 32);

        return $ids === null || $types === null ? null : ['channel_ids' => $ids, 'alert_types' => $types] + $rule;
    }

    /**
     * Canal para o navegador: só o host do webhook (o caminho pode ser o segredo do Slack) e a lista de destinatários.
     *
     * @param  array{state:string,data:list<array<string,mixed>>,nextCursor:?string,retryAfter:?int}  $list
     * @return array{state:string,data:list<array<string,mixed>>,nextCursor:?string,retryAfter:?int}
     */
    private function channels(array $list): array
    {
        $list['data'] = array_map(function (array $c): array {
            $webhook = is_array($c['webhook']) ? $c['webhook'] : null;
            $email = is_array($c['email']) ? $c['email'] : null;
            $host = is_string($webhook['url'] ?? null) ? parse_url($webhook['url'], PHP_URL_HOST) : null;
            $to = array_values(array_filter(is_array($email['to'] ?? null) ? $email['to'] : [], 'is_string'));

            return ['id' => $c['id'], 'name' => $c['name'], 'enabled' => $c['enabled'], 'kind' => $c['kind'], 'revision' => $c['revision'],
                'webhook' => $webhook === null ? null : ['host' => is_string($host) ? $host : null, 'format' => is_string($webhook['format'] ?? null) ? $webhook['format'] : null,
                    'credential_profile_id' => is_string($webhook['credential_profile_id'] ?? null) ? $webhook['credential_profile_id'] : null],
                'email' => $email === null ? null : ['to' => $to, 'subject_prefix' => is_string($email['subject_prefix'] ?? null) ? $email['subject_prefix'] : '']];
        }, $list['data']);

        return $list;
    }

    /**
     * Só os perfis de finalidade `notification` (token HTTPS): o perfil de outra finalidade não serve a um canal.
     *
     * @param  list<array<string,mixed>>  $profiles
     * @return list<array<string,mixed>>
     */
    private function notificationProfiles(array $profiles): array
    {
        $only = array_filter($profiles, fn (array $p): bool => ($p['purpose'] ?? null) === 'notification' && is_string($p['id'] ?? null) && is_string($p['name'] ?? null));

        return array_values(array_map(fn (array $p): array => ['id' => $p['id'], 'name' => $p['name'], 'state' => ($p['state'] ?? null) === 'expired' ? 'expired' : 'active'], $only));
    }

    private function base(string $organizationId): string
    {
        return '/api/v1/organizations/'.rawurlencode($organizationId);
    }
}
