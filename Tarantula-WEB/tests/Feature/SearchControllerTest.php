<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

/**
 * Busca global do topo (07-T15, DEC-134): a WEB só repassa a sessão, o texto e a organização ao SERVER e devolve os campos conhecidos.
 * O que a pessoa pode achar (permissão, isolamento por organização) é do SERVER e é provado nos testes dele; aqui se prova que o PHP
 * não decide, não completa, não filtra e não transforma falha em "nada encontrado".
 */
class SearchControllerTest extends TestCase
{
    private const TOKEN = 'search-token-0123456789abcdef0123456789abcdef0123456789abcdef01234567';

    private function row(string $type, string $id, string $title, array $over = []): array
    {
        return $over + ['type' => $type, 'id' => $id, 'title' => $title, 'subtitle' => null, 'status' => 'active', 'organization_id' => 'org-1', 'organization_name' => 'Org um'];
    }

    private function fakeServer(mixed $answer): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests();
        Http::fake(['*api/v1/search*' => $answer, '*' => Http::response(['data' => [], 'next_cursor' => null])]);
    }

    private function search(string $query)
    {
        return $this->withSession(['server_token' => self::TOKEN])->getJson('/search?'.$query);
    }

    /** @return list<Request> */
    private function sent(): array
    {
        return Http::recorded(fn (Request $request) => str_contains($request->url(), '/api/v1/search'))->map(fn (array $pair) => $pair[0])->values()->all();
    }

    public function test_it_forwards_the_text_and_the_organization_and_returns_what_the_server_returned(): void
    {
        $this->fakeServer(Http::response(['data' => [
            $this->row('asset', 'a1', 'core-sw-9', ['subtitle' => '10.0.0.9']),
            $this->row('organization', 'org-1', 'Org um'),
            $this->row('user', 'u1', 'Ana', ['subtitle' => 'ana', 'organization_name' => null]),
        ], 'next_cursor' => null]));

        $reply = $this->search('q='.rawurlencode('50% core').'&organization_id=org-1')->assertOk();
        $this->assertStringContainsString('no-store', (string) $reply->headers->get('Cache-Control'));

        $reply->assertJsonPath('state', 'ready')->assertJsonPath('more', false)->assertJsonCount(3, 'data')->assertJsonPath('data.0.title', 'core-sw-9')->assertJsonPath('data.2.subtitle', 'ana');
        $sent = $this->sent();
        $this->assertCount(1, $sent);
        parse_str((string) parse_url($sent[0]->url(), PHP_URL_QUERY), $query);
        $this->assertSame(['q' => '50% core', 'limit' => '20', 'organization_id' => 'org-1'], $query);
        $this->assertSame('Bearer '.self::TOKEN, $sent[0]->header('Authorization')[0]);
    }

    public function test_only_the_known_fields_reach_the_browser(): void
    {
        $this->fakeServer(Http::response(['data' => [$this->row('user', 'u1', 'Ana', ['email' => 'ana@example.org', 'password_hash' => 'NAO-DEVE-SAIR'])], 'next_cursor' => null]));

        $body = (string) $this->search('q=ana&organization_id=org-1')->assertOk()->getContent();

        $this->assertStringNotContainsString('NAO-DEVE-SAIR', $body);
        $this->assertStringNotContainsString('ana@example.org', $body);
    }

    public function test_it_forwards_only_what_it_knows_and_a_global_administrator_may_search_without_an_organization(): void
    {
        $this->fakeServer(Http::response(['data' => [], 'next_cursor' => null]));

        $this->search('q=core&type=user&limit=1000&cursor=zzz&organization_id='.rawurlencode('../x'))->assertOk();
        $this->search('q=core')->assertOk();

        [$first, $second] = $this->sent();
        parse_str((string) parse_url($first->url(), PHP_URL_QUERY), $a);
        parse_str((string) parse_url($second->url(), PHP_URL_QUERY), $b);
        $this->assertSame(['q' => 'core', 'limit' => '20'], $a, 'tipo, limite, cursor e organização fora do formato não seguem');
        $this->assertSame(['q' => 'core', 'limit' => '20'], $b, 'sem organização: a instalação inteira (o SERVER só aceita do administrador global)');
    }

    public function test_a_next_cursor_is_reported_as_more_results_never_followed(): void
    {
        $this->fakeServer(Http::response(['data' => [$this->row('asset', 'a1', 'core-1')], 'next_cursor' => 'abc']));

        $this->search('q=core&organization_id=org-1')->assertOk()->assertJsonPath('more', true)->assertJsonPath('state', 'ready');
        $this->assertCount(1, $this->sent(), 'não segue o cursor sozinho');
    }

    public function test_a_failure_is_a_state_and_never_an_empty_list(): void
    {
        foreach ([[Http::response(['code' => 'forbidden'], 403), 'forbidden'], [Http::response(['code' => 'rate'], 429), 'busy'], [Http::response(['code' => 'unavailable'], 503), 'unavailable'],
            [Http::response(['code' => 'invalid_request'], 400), 'unavailable'], [Http::response(['code' => 'not_found'], 404), 'unavailable'],
            [fn () => throw new ConnectionException('down'), 'unavailable'], [Http::response('nao-json', 200), 'unavailable'], [Http::response(['data' => 'nao-e-lista', 'next_cursor' => null]), 'unavailable']] as [$answer, $state]) {
            $this->fakeServer($answer);

            $this->search('q=core&organization_id=org-1')->assertOk()->assertJsonPath('state', $state)->assertJsonPath('data', [])->assertJsonPath('more', false);
        }
    }

    public function test_a_search_timeout_of_the_server_is_busy_but_a_plain_503_is_a_failure(): void
    {
        // 503 com Retry-After = `search_timeout` do SERVER: a tela espera ("ocupado"). 503 sem ele continua sendo falha.
        $this->fakeServer(Http::response(['code' => 'search_timeout'], 503, ['Retry-After' => '5']));
        $this->search('q=core&organization_id=org-1')->assertOk()->assertJsonPath('state', 'busy')->assertJsonPath('data', [])->assertJsonPath('more', false);

        $this->fakeServer(Http::response(['code' => 'database_unavailable'], 503));
        $this->search('q=core&organization_id=org-1')->assertOk()->assertJsonPath('state', 'unavailable');
    }

    public function test_the_search_is_limited_per_session_and_the_limit_is_a_429_the_field_shows_as_busy(): void
    {
        $this->fakeServer(Http::response(['data' => [], 'next_cursor' => null]));

        for ($i = 0; $i < 30; $i++) {
            $this->search('q=core&organization_id=org-1')->assertOk();
        }
        $this->search('q=core&organization_id=org-1')->assertStatus(429);
        $this->assertCount(30, $this->sent(), 'a 31ª não chega ao SERVER');
        // Controle: outra sessão tem a sua própria cota (o limite é por sessão, não da instalação).
        $this->withSession(['server_token' => 'outra-'.self::TOKEN])->getJson('/search?q=core&organization_id=org-1')->assertOk();
    }

    public function test_a_row_out_of_the_contract_invalidates_the_whole_answer(): void
    {
        foreach ([$this->row('vlan', 'v1', 'inventado'), ['type' => 'asset', 'id' => 'a1'], 'texto'] as $bad) {
            $this->fakeServer(Http::response(['data' => [$this->row('asset', 'a0', 'ok'), $bad], 'next_cursor' => null]));

            $this->search('q=core&organization_id=org-1')->assertOk()->assertJsonPath('state', 'unavailable')->assertJsonPath('data', []);
        }
    }

    public function test_an_expired_server_session_is_a_401_for_the_script_to_send_to_the_login(): void
    {
        $this->fakeServer(Http::response(['code' => 'unauthorized'], 401));

        $this->search('q=core&organization_id=org-1')->assertStatus(401)->assertJsonPath('state', 'expired');
    }

    public function test_without_a_session_nothing_goes_to_the_server(): void
    {
        $this->fakeServer(Http::response(['data' => [], 'next_cursor' => null]));

        $this->getJson('/search?q=core')->assertRedirect('/login');
        $this->assertSame([], $this->sent());
    }
}
