<?php

namespace Tests\Feature;

use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Factory;
use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

/**
 * Atividade (leitura da auditoria, 01R-T9/T11) sobre a API REAL (admin.openapi.yaml: GET /organizations/{o}/audit-events e
 * GET /audit-events). ServerApi falso por ação. Quem pode ler, a redação de `details` e a validação dos filtros são do SERVER;
 * aqui se prova o que a WEB envia, mostra e nunca inventa.
 */
class ActivityScreenTest extends TestCase
{
    private const TOKEN = 'activity-screen-token-0123456789abcdef0123456789abcdef0123456789abcdef';

    private const BASE = 'http://127.0.0.1:8080/api/v1';

    private function event(array $override = []): array
    {
        return $override + [
            'id' => 'ev-1', 'organization_id' => 'org-1', 'actor_user_id' => 'u-1', 'action' => 'site.created', 'outcome' => 'completed',
            'correlation_id' => 'corr-1', 'occurred_at_unix_seconds' => 1_777_000_000, 'details' => ['site_id' => 's-1', 'count' => 2],
        ];
    }

    private function fakeServer(array $first = [], bool $global = false): void
    {
        Http::swap(new Factory);
        Http::preventStrayRequests(); // as respostas de Http::fake acumulam; cada chamada começa do zero
        Http::fake($first + [
            '*/api/v1/auth/me' => Http::response(['id' => 'u1', 'username' => 'qa', 'display_name' => 'QA', 'is_global_administrator' => $global]),
            '*/organizations/org-1/audit-events*' => Http::response(['data' => [$this->event()], 'next_cursor' => 'cur-2']),
            '*/api/v1/audit-events*' => Http::response(['data' => [$this->event(['id' => 'ev-9', 'organization_id' => null, 'actor_user_id' => null, 'action' => 'purge.assets'])], 'next_cursor' => null]),
            '*/api/v1/organizations?limit=50' => Http::response(['data' => [['id' => 'org-1', 'name' => 'org-um', 'status' => 'active']], 'next_cursor' => null]),
            '*/api/v1/instance' => Http::response(['instance_name' => 'inst', 'revision' => 1]),
        ]);
    }

    private function authed()
    {
        return $this->withoutVite()->withSession(['server_token' => self::TOKEN]);
    }

    public function test_the_organization_list_forwards_filters_and_cursor_and_shows_the_events_untouched(): void
    {
        $this->fakeServer();

        $this->authed()->get('/organizations/org-1/activity?actor_id=u-1&action=site.&outcome=completed&from_unix_seconds=1777000000&to_unix_seconds=1777086400&cursor=ab12')
            ->assertOk()->assertInertia(fn (Assert $page) => $page
            ->component('Activity/Index')
            ->where('scope', 'organization')->where('organizationId', 'org-1')->where('state', 'ready')
            ->where('events.0.action', 'site.created')->where('events.0.details', ['site_id' => 's-1', 'count' => 2])
            ->where('events.0.correlation_id', 'corr-1')->where('nextCursor', 'cur-2')
            ->where('filters.action', 'site.')->where('filters.to_unix_seconds', '1777086400'));

        Http::assertSent(fn ($request) => str_starts_with($request->url(), self::BASE.'/organizations/org-1/audit-events?')
            && $request['limit'] == 50 && $request['actor_id'] === 'u-1' && $request['action'] === 'site.' && $request['outcome'] === 'completed'
            && $request['from_unix_seconds'] == 1_777_000_000 && $request['to_unix_seconds'] == 1_777_086_400 && $request['cursor'] === 'ab12');
    }

    public function test_without_filters_only_the_page_size_goes_to_the_server(): void
    {
        $this->fakeServer();

        $this->authed()->get('/organizations/org-1/activity')->assertOk();

        Http::assertSent(fn ($request) => $request->url() === self::BASE.'/organizations/org-1/audit-events?limit=50');
    }

    public function test_the_installation_audit_uses_the_global_endpoint_and_keeps_events_without_organization_or_actor(): void
    {
        $this->fakeServer(global: true);

        $this->authed()->get('/activity')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('scope', 'installation')->where('organizationId', null)
            ->where('events.0.organization_id', null)->where('events.0.actor_user_id', null)->where('events.0.action', 'purge.assets'));

        Http::assertSent(fn ($request) => $request->url() === self::BASE.'/audit-events?limit=50');
    }

    public function test_operators_and_readers_get_the_no_permission_state_not_an_empty_list(): void
    {
        $this->fakeServer(['*/organizations/org-1/audit-events*' => Http::response(['code' => 'forbidden'], 403)]);

        $this->authed()->get('/organizations/org-1/activity')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('state', 'forbidden')->where('events', [])->where('nextCursor', null));
    }

    public function test_a_non_global_account_asking_for_the_installation_audit_gets_the_no_permission_state(): void
    {
        $this->fakeServer(['*/api/v1/audit-events*' => Http::response(['code' => 'forbidden'], 403)]);

        $this->authed()->get('/activity')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('scope', 'installation')->where('state', 'forbidden')->where('events', []));
    }

    public function test_an_organization_the_account_cannot_see_is_a_404(): void
    {
        $this->fakeServer(['*/organizations/org-1/audit-events*' => Http::response(['code' => 'not_found'], 404)]);

        $this->authed()->get('/organizations/org-1/activity')->assertNotFound();
    }

    public function test_the_server_down_or_failing_is_unavailable_and_never_an_invented_list(): void
    {
        Http::fake(fn () => throw new ConnectionException('down'));
        $this->authed()->get('/organizations/org-1/activity')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('state', 'unavailable')->where('serverState', 'unavailable')->where('events', []));

        $this->fakeServer(['*/organizations/org-1/audit-events*' => Http::response(['code' => 'unavailable'], 503)]);
        $this->authed()->get('/organizations/org-1/activity')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('state', 'unavailable')->where('events', []));
    }

    public function test_a_malformed_page_is_unavailable_and_malformed_events_are_dropped(): void
    {
        $this->fakeServer(['*/organizations/org-1/audit-events*' => Http::response(['unexpected' => true])]);
        $this->authed()->get('/organizations/org-1/activity')->assertOk()->assertInertia(fn (Assert $page) => $page->where('state', 'unavailable'));

        $this->fakeServer(['*/organizations/org-1/audit-events*' => Http::response(['data' => [['id' => 'x'], $this->event(), 'texto'], 'next_cursor' => null])]);
        $this->authed()->get('/organizations/org-1/activity')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->has('events', 1)->where('events.0.id', 'ev-1'));
    }

    public function test_filter_errors_of_the_server_become_messages_next_to_each_filter(): void
    {
        $this->fakeServer(['*/organizations/org-1/audit-events*' => Http::response([
            'code' => 'invalid_request', 'errors' => ['to_unix_seconds' => 'not_after_from', 'action' => 'invalid_format', 'cursor' => 'invalid_format'],
        ], 400)]);

        $this->authed()->get('/organizations/org-1/activity?to_unix_seconds=5&action=ABC&cursor=zz')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('events', [])
            ->where('filterErrors.to_unix_seconds', 'A data final deve ser depois da inicial.')
            ->where('filterErrors.action', fn ($message) => str_contains((string) $message, 'letras minúsculas'))
            ->where('filterErrors.cursor', fn ($message) => str_contains((string) $message, 'Volte ao início')));
    }

    public function test_a_400_without_field_errors_still_explains_that_the_filters_were_refused(): void
    {
        $this->fakeServer(['*/organizations/org-1/audit-events*' => Http::response(['code' => 'invalid_request'], 400)]);

        $this->authed()->get('/organizations/org-1/activity')->assertOk()->assertInertia(fn (Assert $page) => $page
            ->where('filterErrors.filters', fn ($message) => str_contains((string) $message, 'não aceitou os filtros')));
    }

    public function test_an_expired_session_goes_to_login(): void
    {
        $this->fakeServer(['*/organizations/org-1/audit-events*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->authed()->get('/organizations/org-1/activity')->assertRedirect('/login');
    }

    public function test_it_needs_a_server_session(): void
    {
        $this->get('/activity')->assertRedirect('/login');
        $this->get('/organizations/org-1/activity')->assertRedirect('/login');
    }

    public function test_the_token_never_reaches_the_page(): void
    {
        $this->fakeServer();

        $html = $this->authed()->get('/organizations/org-1/activity')->assertOk();

        $this->assertStringNotContainsString(self::TOKEN, (string) $html->getContent());
    }
}
