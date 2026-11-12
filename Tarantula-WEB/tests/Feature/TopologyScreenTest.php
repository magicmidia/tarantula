<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

/**
 * Topologia (05-T6) sobre a API REAL (admin.openapi.yaml), com o SERVER simulado por Http::fake e valores sentinela. A WEB só adapta: aqui se prova que o que a tela
 * recebe vem da API (nenhum literal do mockup), que o ETag do grafo é repassado como validador (304), que o Leitor não recebe dica de ação e que a URL de ação forçada
 * volta o `403` do SERVER, que nenhuma decisão é local, que a resposta fora da forma é "indisponível" e que equipamento vira texto (sem v-html).
 */
class TopologyScreenTest extends TestCase
{
    private const TOKEN = 'topology-token-0123456789abcdef0123456789abcdef0123456789abcdef01';

    private const API = '/organizations/org-1/topology/api';

    private function end(string $node, string $port = 'Gi1/0/1', array $o = []): array
    {
        return $o + ['node_id' => $node, 'port' => $port, 'name' => 'dev-'.$node, 'kind' => 'asset', 'asset_id' => $node];
    }

    private function link(array $o = []): array
    {
        return $o + ['id' => 'l1', 'a' => $this->end('n1'), 'b' => $this->end('n2', 'Gi1/0/2'), 'source' => 'lldp', 'protocol' => 'lldp', 'confidence' => 'high', 'state' => 'active', 'stale' => false,
            'first_observed_at_unix_seconds' => 1_777_000_000, 'last_observed_at_unix_seconds' => 1_777_000_500, 'observed_by_a_unix_seconds' => 1_777_000_500, 'observed_by_b_unix_seconds' => 1_777_000_400, 'note' => null, 'revision' => 3];
    }

    private function node(array $o = []): array
    {
        return $o + ['id' => 'n1', 'kind' => 'asset', 'asset_id' => 'n1', 'name' => 'dev-n1', 'site_id' => 'site-1', 'chassis_id' => null, 'mgmt_address' => '192.0.2.10', 'bound_asset_id' => null,
            'suggested_asset_id' => null, 'bound_by' => null, 'unbound' => false, 'last_seen_at_unix_seconds' => 1_777_000_500];
    }

    private function graph(array $o = []): array
    {
        return $o + ['nodes' => [$this->node(), $this->node(['id' => 'n2', 'asset_id' => 'n2', 'name' => 'dev-n2', 'mgmt_address' => '192.0.2.11'])], 'links' => [$this->link()], 'clusters' => [], 'grouped' => false, 'node_count' => 2,
            'link_count' => 1, 'truncated' => false, 'omitted_nodes' => 0, 'omitted_links' => 0, 'generated_at_unix_seconds' => 1_777_000_600, 'latest_observation_at_unix_seconds' => 1_777_000_500, 'stale_after_seconds' => 259200];
    }

    private function fake(array|callable $first = []): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake(is_callable($first) ? $first : $first + [
            '*/organizations/org-1/topology/graph*' => Http::response($this->graph(), 200, ['ETag' => '"7"']),
            '*/organizations/org-1/topology/links/l1/resolve' => Http::response($this->link(['state' => 'rejected', 'revision' => 4])),
            '*/organizations/org-1/topology/links/l1' => Http::response($this->link()),
            '*/organizations/org-1/topology/links*' => Http::response(['data' => [$this->link()], 'next_cursor' => null]),
            '*/organizations/org-1/topology/nodes*' => Http::response(['data' => [$this->node(['id' => 'nb1', 'kind' => 'neighbor', 'asset_id' => null, 'unbound' => true, 'suggested_asset_id' => 'n9'])], 'next_cursor' => null]),
            '*/organizations/org-1/topology/refresh' => Http::response(['id' => 'req-1', 'accepted_at_unix_seconds' => 1, 'accepted' => [['asset_id' => 'n1', 'job_id' => 'j1']], 'refused' => [['asset_id' => 'n2', 'reason' => 'agent_outdated']]], 202),
            '*/organizations/org-1/topology-settings' => Http::response(['stale_after_seconds' => 3600, 'revision' => 2]),
            '*/organizations/org-1/memberships*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/organizations/org-1/problem-reports*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*/api/v1/models*' => Http::response(['data' => [['model_sha256' => str_repeat('a', 64), 'model_id' => 'sw', 'version' => 1, 'vendor' => 'Acme', 'platform' => 'os', 'secret' => 'nao-deve-passar']], 'next_cursor' => null]),
            '*/organizations/org-1/sites*' => Http::response(['data' => [['id' => 'site-1', 'name' => 'Matriz']], 'next_cursor' => null]),
            '*/organizations/org-1/assets*' => Http::response(['data' => [['id' => 'n1', 'hostname' => 'sw-1', 'display_name' => null, 'management_ip' => '192.0.2.10', 'site_id' => null]], 'next_cursor' => null]),
        ]);
    }

    private function authed(array $user = ['is_global_administrator' => false])
    {
        $this->app->forgetScopedInstances();

        return $this->withoutVite()->withSession(['server_token' => self::TOKEN, 'server_user' => $user + ['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA']]);
    }

    private function sent(string $method, string $suffix): ?Request
    {
        $found = Http::recorded(fn (Request $r) => $r->method() === $method && str_ends_with(strtok($r->url(), '?'), $suffix))->last();

        return $found[0] ?? null;
    }

    private function key(): string
    {
        return 'key-'.bin2hex(random_bytes(8));
    }

    // ---------------------------------------------------------------- página e dicas de papel

    public function test_the_page_hints_follow_the_role_and_never_decide_for_the_server(): void
    {
        $this->fake();
        $this->authed()->get('/organizations/org-1/topology')->assertOk()->assertInertia(fn (Assert $p) => $p->component('Topology/Index')->where('caps.admin', true)->where('caps.operate', true)->where('organizationId', 'org-1'));

        // Operador: sem lista de vínculos (403), mas cria relatório de problema (200).
        $this->fake(['*/organizations/org-1/memberships*' => Http::response([], 403)]);
        $this->authed()->get('/organizations/org-1/topology')->assertInertia(fn (Assert $p) => $p->where('caps.admin', false)->where('caps.operate', true));

        // Leitor: nenhuma dica de ação (ele só lê o grafo).
        $this->fake(['*/organizations/org-1/memberships*' => Http::response([], 403), '*/organizations/org-1/problem-reports*' => Http::response([], 403)]);
        $this->authed()->get('/organizations/org-1/topology')->assertInertia(fn (Assert $p) => $p->where('caps.admin', false)->where('caps.operate', false));
    }

    public function test_the_page_requires_a_server_session(): void
    {
        $this->fake();
        $this->withoutVite()->get('/organizations/org-1/topology')->assertRedirect();
        $this->withoutVite()->getJson(self::API.'/graph')->assertRedirect();
        $this->withoutVite()->postJson(self::API.'/refresh', [])->assertRedirect();
    }

    // ---------------------------------------------------------------- grafo

    public function test_the_graph_comes_from_the_api_reduced_to_known_fields_with_the_etag_as_cache_validator(): void
    {
        $graph = $this->graph();
        $graph['nodes'][0]['credencial'] = 'segredo-plantado';
        $graph['links'][0]['utilizacao'] = 87;
        $this->fake(['*/organizations/org-1/topology/graph*' => Http::response($graph, 200, ['ETag' => '"7"'])]);
        $response = $this->authed()->getJson(self::API.'/graph?include_stale=1&limit=500')->assertOk();
        $response->assertJsonPath('ok', true)->assertJsonPath('data.etag', '7')->assertJsonPath('data.graph.nodes.0.name', 'dev-n1')->assertJsonPath('data.graph.links.0.confidence', 'high');
        $this->assertStringNotContainsString('segredo-plantado', $response->getContent());
        $this->assertStringNotContainsString('utilizacao', $response->getContent(), 'utilização de enlace não existe (P-52): nada além do contrato chega ao navegador');
        $this->assertStringContainsString('include_stale=true', (string) $this->sent('GET', '/topology/graph')?->url());
    }

    public function test_if_none_match_is_forwarded_and_a_304_goes_back_so_the_screen_keeps_what_it_has(): void
    {
        $this->fake(['*/organizations/org-1/topology/graph*' => Http::response('', 304, ['ETag' => '"7"'])]);
        $this->authed()->getJson(self::API.'/graph', ['If-None-Match' => '"7"'])->assertStatus(304)->assertHeader('ETag', '"7"');
        $this->assertSame('"7"', $this->sent('GET', '/topology/graph')->header('If-None-Match')[0] ?? null);

        // Validador malformado nunca chega ao SERVER (nada de cabeçalho arbitrário).
        $this->fake();
        $this->authed()->getJson(self::API.'/graph', ['If-None-Match' => "\"7\"\r\nX-Evil: 1"])->assertOk();
        $this->assertSame([], $this->sent('GET', '/topology/graph')->header('If-None-Match'));
    }

    public function test_the_graph_query_is_only_the_documented_filters_and_a_bad_value_never_reaches_the_server(): void
    {
        $this->fake();
        $this->authed()->getJson(self::API.'/graph?site=site-1&focus=n1&depth=2&group=site&expand=unassigned&limit=300')->assertOk();
        $url = (string) $this->sent('GET', '/topology/graph')->url();
        foreach (['site=site-1', 'focus=n1', 'depth=2', 'group=site', 'expand=unassigned', 'limit=300'] as $part) {
            $this->assertStringContainsString($part, $url);
        }
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake();
        foreach (['depth=9', 'limit=501', 'group=pais', 'site=../x', 'focus=a%20b'] as $bad) {
            $this->authed()->getJson(self::API."/graph?$bad")->assertStatus(422)->assertJsonPath('code', 'invalid_request');
        }
        Http::assertNothingSent();
    }

    public function test_a_grouped_graph_keeps_the_clusters_and_no_nodes(): void
    {
        $grouped = $this->graph(['nodes' => [], 'links' => [], 'grouped' => true, 'node_count' => 1200, 'link_count' => 2000, 'clusters' => [['site_id' => 'site-1', 'managed_nodes' => 900, 'unmanaged_nodes' => 100], ['site_id' => null, 'managed_nodes' => 200, 'unmanaged_nodes' => 0]]]);
        $this->fake(['*/organizations/org-1/topology/graph*' => Http::response($grouped, 200, ['ETag' => '"9"'])]);
        $this->authed()->getJson(self::API.'/graph')->assertJsonPath('data.graph.grouped', true)->assertJsonPath('data.graph.clusters.1.site_id', null)->assertJsonPath('data.graph.nodes', [])->assertJsonPath('data.graph.node_count', 1200);
    }

    public function test_a_reader_gets_the_neighbor_exactly_as_the_server_sent_without_invented_placeholders(): void
    {
        $graph = $this->graph(['nodes' => [$this->node(['id' => 'nb1', 'kind' => 'neighbor', 'asset_id' => null, 'chassis_id' => null, 'mgmt_address' => null, 'name' => 'viz'])]]);
        $this->fake(['*/organizations/org-1/topology/graph*' => Http::response($graph, 200, ['ETag' => '"7"'])]);
        $json = $this->authed()->getJson(self::API.'/graph')->assertOk()->json('data.graph.nodes.0');
        $this->assertNull($json['mgmt_address']);
        $this->assertNull($json['chassis_id']);
    }

    public function test_graph_states_forbidden_not_found_expired_unavailable_malformed_and_connection_down(): void
    {
        foreach ([403 => 'forbidden', 404 => 'not_found'] as $status => $_) {
            $this->fake(['*/organizations/org-1/topology/graph*' => Http::response(['code' => 'forbidden'], $status)]);
            $this->authed()->getJson(self::API.'/graph')->assertStatus($status)->assertJsonPath('state', 'refused')->assertJsonPath('status', $status);
        }
        $this->fake(['*/organizations/org-1/topology/graph*' => Http::response([], 503)]);
        $this->authed()->getJson(self::API.'/graph')->assertOk()->assertJsonPath('ok', false)->assertJsonPath('state', 'unavailable');

        $broken = $this->graph();
        unset($broken['nodes'][0]['kind']);
        $this->fake(['*/organizations/org-1/topology/graph*' => Http::response($broken)]);
        $this->authed()->getJson(self::API.'/graph')->assertJsonPath('state', 'unavailable');
        $this->fake(['*/organizations/org-1/topology/graph*' => Http::response(['nodes' => 'x'])]);
        $this->authed()->getJson(self::API.'/graph')->assertJsonPath('state', 'unavailable');

        $this->fake(['*/organizations/org-1/topology/graph*' => Http::response([], 401)]);
        $this->authed()->getJson(self::API.'/graph')->assertStatus(401)->assertJsonPath('state', 'unauthorized');
        $this->fake(fn () => throw new ConnectionException('down'));
        $this->authed()->getJson(self::API.'/graph')->assertJsonPath('state', 'unavailable');
    }

    public function test_equipment_names_and_notes_reach_the_browser_as_plain_text_and_the_screens_never_use_html_injection(): void
    {
        $graph = $this->graph();
        $graph['nodes'][0]['name'] = '<script>alert(1)</script>';
        $graph['links'][0]['note'] = '<img src=x onerror=alert(2)>';
        $graph['links'][0]['a']['name'] = "ctl\x07<b>";
        $this->fake(['*/organizations/org-1/topology/graph*' => Http::response($graph, 200, ['ETag' => '"7"'])]);
        $json = $this->authed()->getJson(self::API.'/graph')->assertOk()->json('data.graph');
        $this->assertSame('<script>alert(1)</script>', $json['nodes'][0]['name'], 'dado literal: a tela o renderiza com {{ }}');

        foreach (['Pages/Topology', 'Components/Topology', 'Pages/Tools', 'Components/Tools', 'Components/AssetNeighborsPanel.vue'] as $path) {
            $full = resource_path('js/'.$path);
            $files = is_dir($full) ? glob($full.'/*.vue') : [$full];
            $this->assertNotEmpty($files, $path);
            foreach ($files as $file) {
                $this->assertDoesNotMatchRegularExpression('/v-html|innerHTML|outerHTML|insertAdjacentHTML|document\.write/', (string) file_get_contents($file), basename($file));
            }
        }
    }

    public function test_no_literal_from_the_mockup_is_rendered_by_the_product(): void
    {
        $blocked = ['core-sw-01', 'worker-01', '10.20.3.0/24', 'há 6 min', 'ICMP + TCP SYN + LLDP', '254 endereços', '8 threads', 'Vizinhos LLDP', 'v0.0.8'];
        foreach ([resource_path('js'), app_path(), lang_path()] as $dir) {
            if (! is_dir($dir)) {
                continue;
            }
            foreach (new \RecursiveIteratorIterator(new \RecursiveDirectoryIterator($dir, \FilesystemIterator::SKIP_DOTS)) as $file) {
                if (! preg_match('/\.(vue|ts|php|json)$/', $file->getFilename())) {
                    continue;
                }
                $text = (string) file_get_contents($file->getPathname());
                foreach ($blocked as $literal) {
                    if (in_array($literal, ['Vizinhos LLDP', 'v0.0.8'], true) && ! str_contains($file->getPathname(), 'Topology') && ! str_contains($file->getPathname(), 'Tools') && ! str_contains($file->getPathname(), 'Neighbors')) {
                        continue;
                    }
                    $this->assertStringNotContainsString($literal, $text, $file->getPathname());
                }
            }
        }
    }

    // ---------------------------------------------------------------- enlaces e nós

    public function test_the_link_list_and_detail_are_reduced_to_the_contract_and_keep_observations(): void
    {
        $detail = $this->link(['observations' => [['reporter_asset_id' => 'n1', 'source' => 'snmp_lldp_mib', 'complete' => true, 'local_port' => 'Gi1', 'remote_port' => 'Gi2', 'remote_chassis_id' => null, 'remote_mgmt_address' => null, 'observed_at_unix_seconds' => 5]]]);
        $this->fake(['*/organizations/org-1/topology/links/l1' => Http::response($detail, 200, ['ETag' => '"3"'])]);
        $this->authed()->getJson(self::API.'/links/l1')->assertOk()->assertJsonPath('data.link.observations.0.local_port', 'Gi1')->assertJsonPath('data.link.revision', 3);
        $this->fake();
        $this->authed()->getJson(self::API.'/links?source=manual&include_stale=0&asset=n1')->assertOk()->assertJsonPath('data.links.0.id', 'l1');
        $url = (string) $this->sent('GET', '/topology/links')->url();
        $this->assertStringContainsString('source=manual', $url);
        $this->assertStringContainsString('include_stale=false', $url);
    }

    public function test_a_manual_link_is_sent_with_idempotency_and_only_one_identifier_per_end(): void
    {
        $this->fake(['*/organizations/org-1/topology/links' => Http::response($this->link(['source' => 'manual', 'confidence' => 'asserted', 'revision' => 1]), 201)]);
        $key = $this->key();
        $this->authed()->postJson(self::API.'/links', ['a' => ['asset_id' => 'n1', 'port' => 'Gi1'], 'b' => ['node_id' => 'nb1', 'port' => 'Gi2'], 'note' => 'cabo azul', 'idempotency_key' => $key])
            ->assertOk()->assertJsonPath('ok', true)->assertJsonPath('data.link.source', 'manual');
        $sent = $this->sent('POST', '/topology/links');
        $this->assertSame($key, $sent->header('Idempotency-Key')[0]);
        $this->assertSame(['a' => ['asset_id' => 'n1', 'port' => 'Gi1'], 'b' => ['node_id' => 'nb1', 'port' => 'Gi2'], 'note' => 'cabo azul'], $sent->data());

        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake();
        $this->authed()->postJson(self::API.'/links', ['a' => ['asset_id' => 'n1', 'node_id' => 'n2', 'port' => 'x'], 'b' => ['node_id' => 'nb1'], 'idempotency_key' => $this->key()])->assertStatus(422);
        $this->authed()->postJson(self::API.'/links', ['a' => ['port' => 'x'], 'b' => ['node_id' => 'nb1'], 'idempotency_key' => $this->key()])->assertStatus(422);
        $this->authed()->postJson(self::API.'/links', ['a' => ['asset_id' => 'n1'], 'b' => ['node_id' => 'nb1']])->assertStatus(422);
        Http::assertNothingSent();
    }

    public function test_the_server_refusal_reaches_the_screen_with_its_code_and_a_forced_action_by_a_reader_is_the_servers_403(): void
    {
        $this->fake(['*/organizations/org-1/topology/links' => Http::response(['code' => 'forbidden'], 403)]);
        // O usuário da sessão ser "administrador global" NÃO muda nada: quem decide é o SERVER.
        $this->authed(['is_global_administrator' => true])->postJson(self::API.'/links', ['a' => ['asset_id' => 'n1'], 'b' => ['asset_id' => 'n2'], 'idempotency_key' => $this->key()])
            ->assertStatus(403)->assertJsonPath('state', 'refused')->assertJsonPath('status', 403);
        $this->fake(['*/organizations/org-1/topology/links' => Http::response(['code' => 'link_exists'], 409)]);
        $this->authed()->postJson(self::API.'/links', ['a' => ['asset_id' => 'n1'], 'b' => ['asset_id' => 'n2'], 'idempotency_key' => $this->key()])->assertStatus(409)->assertJsonPath('code', 'link_exists');
        // Controle positivo: a mesma rota, autorizada pelo SERVER, funciona.
        $this->fake(['*/organizations/org-1/topology/links' => Http::response($this->link(['source' => 'manual']), 201)]);
        $this->authed()->postJson(self::API.'/links', ['a' => ['asset_id' => 'n1'], 'b' => ['asset_id' => 'n2'], 'idempotency_key' => $this->key()])->assertOk()->assertJsonPath('ok', true);
    }

    public function test_a_mutation_with_an_uncertain_result_is_never_reported_as_not_done(): void
    {
        $this->fake(['*/organizations/org-1/topology/links' => Http::response([], 503)]);
        $this->authed()->postJson(self::API.'/links', ['a' => ['asset_id' => 'n1'], 'b' => ['asset_id' => 'n2'], 'idempotency_key' => $this->key()])->assertOk()->assertJsonPath('state', 'uncertain');
        $this->fake(fn () => throw new ConnectionException('timeout'));
        $this->authed()->postJson(self::API.'/links', ['a' => ['asset_id' => 'n1'], 'b' => ['asset_id' => 'n2'], 'idempotency_key' => $this->key()])->assertJsonPath('state', 'uncertain');
        $this->authed()->postJson(self::API.'/links/l1/resolve', ['decision' => 'reject', 'revision' => 3, 'idempotency_key' => $this->key()])->assertJsonPath('state', 'uncertain');
    }

    public function test_note_delete_and_resolve_carry_the_revision_as_if_match_and_a_stale_revision_is_the_servers_412(): void
    {
        $this->fake();
        $this->authed()->putJson(self::API.'/links/l1', ['note' => 'nova', 'revision' => 3, 'idempotency_key' => $this->key()])->assertOk();
        $put = $this->sent('PATCH', '/topology/links/l1');
        $this->assertSame('"3"', $put->header('If-Match')[0]);
        $this->assertSame(['note' => 'nova'], $put->data());

        $this->authed()->postJson(self::API.'/links/l1/resolve', ['decision' => 'accept', 'note' => 'ok', 'revision' => 4, 'idempotency_key' => $this->key()])->assertOk()->assertJsonPath('data.link.revision', 4);
        $resolve = $this->sent('POST', '/topology/links/l1/resolve');
        $this->assertSame('"4"', $resolve->header('If-Match')[0]);
        $this->assertSame(['decision' => 'accept', 'note' => 'ok'], $resolve->data());

        $this->authed()->deleteJson(self::API.'/links/l1', ['revision' => 3, 'idempotency_key' => $this->key()])->assertOk();
        $this->assertSame('"3"', $this->sent('DELETE', '/topology/links/l1')->header('If-Match')[0]);

        $this->fake(['*/organizations/org-1/topology/links/l1/resolve' => Http::response(['code' => 'precondition_failed'], 412)]);
        $this->authed()->postJson(self::API.'/links/l1/resolve', ['decision' => 'reject', 'revision' => 1, 'idempotency_key' => $this->key()])->assertStatus(412)->assertJsonPath('state', 'refused');
        $this->authed()->postJson(self::API.'/links/l1/resolve', ['decision' => 'talvez', 'revision' => 1, 'idempotency_key' => $this->key()])->assertStatus(422);
    }

    public function test_binding_a_neighbor_to_an_asset_and_releasing_it_only_forward_the_ids(): void
    {
        $this->fake(['*/organizations/org-1/topology/nodes/nb1/bind' => Http::response(['node_id' => 'nb1', 'asset_id' => 'n9', 'bound_by' => 'manual']), '*/organizations/org-1/topology/nodes/nb1/unbind' => Http::response(['node_id' => 'nb1', 'unbound' => true])]);
        $this->authed()->getJson(self::API.'/nodes')->assertOk()->assertJsonPath('data.nodes.0.suggested_asset_id', 'n9');
        $this->assertStringContainsString('unbound=true', (string) $this->sent('GET', '/topology/nodes')->url());
        $this->authed()->postJson(self::API.'/nodes/nb1/bind', ['asset_id' => 'n9', 'idempotency_key' => $this->key()])->assertOk()->assertJsonPath('data.bound_by', 'manual');
        $this->assertSame(['asset_id' => 'n9'], $this->sent('POST', '/topology/nodes/nb1/bind')->data());
        $this->authed()->postJson(self::API.'/nodes/nb1/unbind', ['idempotency_key' => $this->key()])->assertOk()->assertJsonPath('data.unbound', true);
        $this->authed()->postJson(self::API.'/nodes/nb1/bind', ['asset_id' => '../x', 'idempotency_key' => $this->key()])->assertStatus(422);
    }

    // ---------------------------------------------------------------- Redescobrir (refresh)

    public function test_refresh_shows_accepted_and_refused_with_the_reason_including_agent_outdated(): void
    {
        $this->fake();
        $hash = str_repeat('a', 64);
        $response = $this->authed()->postJson(self::API.'/refresh', ['model_sha256' => $hash, 'asset_ids' => ['n1', 'n2'], 'idempotency_key' => $this->key()])->assertOk();
        $response->assertJsonPath('data.accepted.0.job_id', 'j1')->assertJsonPath('data.refused.0.reason', 'agent_outdated')->assertJsonPath('data.id', 'req-1');
        $this->assertSame(['model_sha256' => $hash, 'asset_ids' => ['n1', 'n2']], $this->sent('POST', '/topology/refresh')->data());
        $this->authed()->postJson(self::API.'/refresh', ['model_sha256' => $hash, 'site_id' => 'site-1', 'idempotency_key' => $this->key()])->assertOk();
        $this->assertSame(['model_sha256' => $hash, 'site_id' => 'site-1'], $this->sent('POST', '/topology/refresh')->data());
    }

    public function test_refresh_when_nothing_enters_returns_the_409_with_the_refused_list_and_a_reader_gets_the_servers_403(): void
    {
        $this->fake(['*/organizations/org-1/topology/refresh' => Http::response(['code' => 'nothing_accepted', 'refused' => [['asset_id' => 'n1', 'reason' => 'not_authorized'], ['asset_id' => 'n2', 'reason' => 'not_served']]], 409)]);
        $this->authed()->postJson(self::API.'/refresh', ['model_sha256' => str_repeat('b', 64), 'asset_ids' => ['n1', 'n2'], 'idempotency_key' => $this->key()])
            ->assertStatus(409)->assertJsonPath('refused.0.reason', 'not_authorized')->assertJsonPath('refused.1.reason', 'not_served');
        $this->fake(['*/organizations/org-1/topology/refresh' => Http::response(['code' => 'forbidden'], 403)]);
        $this->authed()->postJson(self::API.'/refresh', ['model_sha256' => str_repeat('b', 64), 'asset_ids' => ['n1'], 'idempotency_key' => $this->key()])->assertStatus(403)->assertJsonPath('state', 'refused');
    }

    public function test_refresh_form_is_validated_without_calling_the_server_and_an_uncertain_result_is_not_resent(): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake();
        $h = str_repeat('c', 64);
        foreach ([['model_sha256' => 'x', 'asset_ids' => ['n1']], ['model_sha256' => $h], ['model_sha256' => $h, 'asset_ids' => ['n1'], 'site_id' => 's'], ['model_sha256' => $h, 'asset_ids' => []],
            ['model_sha256' => $h, 'asset_ids' => array_map(fn ($i) => "a$i", range(1, 51))]] as $bad) {
            $this->authed()->postJson(self::API.'/refresh', $bad + ['idempotency_key' => $this->key()])->assertStatus(422);
        }
        Http::assertNothingSent();
        $this->fake(['*/organizations/org-1/topology/refresh' => Http::response([], 500)]);
        $this->authed()->postJson(self::API.'/refresh', ['model_sha256' => $h, 'asset_ids' => ['n1'], 'idempotency_key' => $this->key()])->assertJsonPath('state', 'uncertain');
        $this->assertCount(1, Http::recorded(fn (Request $r) => str_ends_with($r->url(), '/topology/refresh')), 'o PHP nunca reenvia sozinho');
    }

    // ---------------------------------------------------------------- obsolescência e escolhas

    public function test_staleness_setting_is_read_and_written_with_if_match(): void
    {
        $this->fake();
        $this->authed()->getJson(self::API.'/settings')->assertOk()->assertJsonPath('data.stale_after_seconds', 3600);
        $this->authed()->putJson(self::API.'/settings', ['stale_after_seconds' => 7200, 'revision' => 2, 'idempotency_key' => $this->key()])->assertOk();
        $put = $this->sent('PUT', '/topology-settings');
        $this->assertSame('"2"', $put->header('If-Match')[0]);
        $this->assertSame(['stale_after_seconds' => 7200], $put->data());
        $this->fake(['*/organizations/org-1/topology-settings' => Http::response(['code' => 'forbidden'], 403)]);
        $this->authed()->getJson(self::API.'/settings')->assertStatus(403)->assertJsonPath('state', 'refused');
    }

    public function test_pickers_keep_only_known_fields(): void
    {
        $this->fake();
        $models = $this->authed()->getJson(self::API.'/pickers?part=models')->assertOk()->assertJsonPath('data.models.0.model_id', 'sw');
        $this->assertStringNotContainsString('nao-deve-passar', $models->getContent());
        $this->authed()->getJson(self::API.'/pickers?part=sites')->assertJsonPath('data.sites.0.name', 'Matriz');
        $this->authed()->getJson(self::API.'/pickers?part=assets&q=sw')->assertJsonPath('data.assets.0.hostname', 'sw-1');
        $this->assertStringContainsString('q=sw', (string) $this->sent('GET', '/assets')->url());
        $this->authed()->getJson(self::API.'/pickers?part=tudo')->assertStatus(422);
    }

    public function test_the_neighbors_panel_route_returns_live_links_and_the_last_refresh(): void
    {
        $this->fake(['*/organizations/org-1/assets/n1/neighbors' => Http::response(['data' => [$this->link(['stale' => true])], 'last_refresh_at_unix_seconds' => 1_777_000_900])]);
        $this->authed()->getJson('/organizations/org-1/assets/n1/neighbors')->assertOk()->assertJsonPath('data.links.0.stale', true)->assertJsonPath('data.last_refresh_at_unix_seconds', 1_777_000_900);
        $this->fake(['*/organizations/org-1/assets/n1/neighbors' => Http::response(['data' => [], 'last_refresh_at_unix_seconds' => null])]);
        $this->authed()->getJson('/organizations/org-1/assets/n1/neighbors')->assertJsonPath('data.links', [])->assertJsonPath('data.last_refresh_at_unix_seconds', null);
        $this->fake(['*/organizations/org-1/assets/n1/neighbors' => Http::response(['data' => 'x'])]);
        $this->authed()->getJson('/organizations/org-1/assets/n1/neighbors')->assertJsonPath('state', 'unavailable');
        $this->fake(['*/organizations/org-1/assets/n1/neighbors' => Http::response([], 404)]);
        $this->authed()->getJson('/organizations/org-1/assets/n1/neighbors')->assertStatus(404)->assertJsonPath('state', 'refused');
    }

    /**
     * Sem DOM de teste (sem dependência nova): cada estado operacional do quadro do 05-T6 precisa ter texto PRÓPRIO no código da tela. Falha se alguém apagar o estado
     * (carregando, sem permissão, falha, vazio que descreve a ação, dados atrasados, parte do grafo, filtros) ou o motivo `agent_outdated` do refresh.
     */
    public function test_every_operational_state_has_its_own_text_in_the_topology_screen(): void
    {
        $page = (string) file_get_contents(resource_path('js/Pages/Topology/Index.vue'));
        foreach (['Carregando a topologia', 'Sem permissão para ver a topologia', 'Não foi possível consultar a topologia', 'Nenhum enlace conhecido', 'Dados atrasados', 'Mostrando parte do grafo',
            'escondido', 'Não foi possível atualizar', 'ainda não há coleta', 'Calculando o layout'] as $text) {
            $this->assertStringContainsString($text, $page.(string) file_get_contents(resource_path('js/lib/topology/model.ts')), $text);
        }
        $this->assertStringContainsString('AGENT desatualizado', (string) file_get_contents(resource_path('js/lib/topology/model.ts')));
        $this->assertStringContainsString('AGENT desatualizado', (string) file_get_contents(resource_path('js/Components/Topology/RefreshDialog.vue')));
        $this->assertStringContainsString('requer permissão de coleta', $page);
    }
}
