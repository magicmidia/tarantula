<?php

namespace Tests\Feature;

use GuzzleHttp\Promise\PromiseInterface;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use Illuminate\Testing\TestResponse;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

class InstanceSettingsTest extends TestCase
{
    private const ADMIN = ['id' => 'a-1', 'username' => 'root', 'display_name' => 'Root', 'is_global_administrator' => true];

    private const MEMBER = ['id' => 'u-2', 'username' => 'ana', 'display_name' => 'Ana', 'is_global_administrator' => false];

    private const INSTANCE = [
        'instance_name' => 'Tarantula NOC', 'public_url' => 'https://ncm.empresa.local', 'timezone' => 'America/Sao_Paulo',
        'locale' => 'pt-BR', 'revision' => 3, 'updated_at_unix_seconds' => 1790000000, 'updated_by' => 'root',
    ];

    private function authed(): array
    {
        return ['server_token' => str_repeat('g', 64)];
    }

    private function patchRequest(array $body = []): TestResponse
    {
        return $this->withSession($this->authed())->from('/settings/general')
            ->patch('/settings/general', $body + ['revision' => 3, 'idempotency_key' => 'geral-1-idem-001']);
    }

    public function test_general_page_shows_the_instance_settings_from_the_server(): void
    {
        Http::fake(['*auth/me' => Http::response(self::ADMIN), '*api/v1/instance' => Http::response(self::INSTANCE)]);

        $this->withSession($this->authed())->get('/settings/general')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page
                ->component('Settings/General')
                ->where('serverState', 'ready')
                ->where('instance.instance_name', 'Tarantula NOC')
                ->where('instance.revision', 3)
                ->where('user.is_global_administrator', true));
    }

    public function test_general_page_for_a_non_global_account_carries_no_public_url(): void
    {
        $readOnly = array_diff_key(self::INSTANCE, ['public_url' => 1, 'updated_by' => 1]);
        Http::fake(['*auth/me' => Http::response(self::MEMBER), '*api/v1/instance' => Http::response($readOnly)]);

        $this->withSession($this->authed())->get('/settings/general')
            ->assertInertia(fn (Assert $page) => $page
                ->where('user.is_global_administrator', false)
                ->where('instance.timezone', 'America/Sao_Paulo')
                ->missing('instance.public_url'));
    }

    public function test_general_page_reports_an_unavailable_server_without_values(): void
    {
        Http::fake(['*' => fn () => throw new \RuntimeException('offline')]);

        $this->withSession($this->authed())->get('/settings/general')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page->where('serverState', 'unavailable')->where('instance', null));
    }

    public function test_general_page_treats_a_server_without_the_resource_as_unavailable(): void
    {
        Http::fake(['*auth/me' => Http::response(self::ADMIN), '*api/v1/instance' => Http::response(['code' => 'not_found'], 404)]);

        $this->withSession($this->authed())->get('/settings/general')
            ->assertInertia(fn (Assert $page) => $page->where('serverState', 'unavailable')->where('instance', null));
    }

    public function test_general_page_expired_session_returns_to_login(): void
    {
        Http::fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->withSession($this->authed())->get('/settings/general')->assertRedirect('/login');
    }

    public function test_general_page_requires_a_server_session(): void
    {
        $this->get('/settings/general')->assertRedirect('/login');
    }

    public function test_saving_sends_only_changed_fields_with_revision_and_idempotency_key(): void
    {
        Http::fake(['*' => Http::response(array_replace(self::INSTANCE, ['instance_name' => 'NOC', 'revision' => 4]))]);

        $this->patchRequest(['instance_name' => 'NOC', 'timezone' => 'America/Manaus'])
            ->assertRedirect('/settings/general')
            ->assertSessionHas('success');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH'
            && str_ends_with($request->url(), '/api/v1/instance')
            && $request->header('If-Match') === ['"3"']
            && $request->header('Idempotency-Key') === ['geral-1-idem-001']
            && $request->data() === ['instance_name' => 'NOC', 'timezone' => 'America/Manaus']);
    }

    public function test_blank_public_url_clears_it_through_clear_fields(): void
    {
        Http::fake(['*' => Http::response(self::INSTANCE)]);

        $this->patchRequest(['public_url' => ''])->assertRedirect('/settings/general');

        Http::assertSent(fn ($request) => $request->data() === ['clear_fields' => ['public_url']]);
    }

    public function test_saving_without_any_field_does_not_call_the_server(): void
    {
        Http::fake();

        $this->patchRequest()->assertSessionHasErrors('instance');

        Http::assertNothingSent();
    }

    public function test_stale_revision_is_reported_and_never_declared_as_saved(): void
    {
        Http::fake(['*' => Http::response(['code' => 'revision_conflict'], 412)]);

        $this->patchRequest(['instance_name' => 'NOC'])
            ->assertRedirect('/settings/general')
            ->assertSessionHasErrors(['instance' => 'As configurações foram alteradas por outra pessoa. Os valores abaixo foram atualizados; revise e aplique novamente.'])
            ->assertSessionMissing('success');
    }

    public function test_non_global_account_is_refused_by_the_server_and_shown_why(): void
    {
        Http::fake(['*' => Http::response(['code' => 'forbidden'], 403)]);

        $this->patchRequest(['instance_name' => 'NOC'])
            ->assertSessionHasErrors(['instance' => 'Somente um administrador global pode alterar as configurações gerais.'])
            ->assertSessionMissing('success');
    }

    public function test_server_validation_and_key_reuse_are_reported(): void
    {
        Http::fake(['*' => Http::sequence()->push(['code' => 'invalid_request'], 400)->push(['code' => 'idempotency_conflict'], 409)]);

        $this->patchRequest(['timezone' => 'Marte/Olympus'])->assertSessionHasErrors('instance');
        $this->patchRequest(['timezone' => 'UTC'])->assertSessionHasErrors(['instance' => 'A chave de operação foi reutilizada com dados diferentes. Tente salvar novamente.']);
    }

    /** M4: depois do envio, falha de transporte é resultado INCERTO, nunca "não foi alterado". */
    public function test_unavailable_server_never_reports_a_save_nor_claims_nothing_changed(): void
    {
        Http::fake(['*' => fn () => throw new \RuntimeException('offline')]);

        $this->patchRequest(['instance_name' => 'NOC'])
            ->assertSessionHasErrors('instance')
            ->assertSessionMissing('success');
        $message = session('errors')->first('instance');
        $this->assertStringContainsString('Não foi possível confirmar o resultado', $message);
        $this->assertStringContainsString('mesma chave de idempotência', $message);
        $this->assertStringNotContainsString('não foram alteradas', $message);
    }

    public function test_expired_session_on_save_returns_to_login(): void
    {
        Http::fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->patchRequest(['instance_name' => 'NOC'])->assertRedirect('/login');
    }

    /** M6/DEC-034: os idiomas aceitos são do SERVER; a WEB só limita o tamanho e repassa o 400 dele. */
    public function test_locale_is_forwarded_and_the_server_decides_the_supported_list(): void
    {
        Http::fake(['*' => Http::response(['code' => 'invalid_request'], 400)]);

        $this->patchRequest(['locale' => 'en-US'])->assertSessionHasErrors('instance');

        Http::assertSent(fn ($request) => $request['locale'] === 'en-US');
    }

    private function fakeShell(Response|PromiseInterface $instance): void
    {
        Http::fake([
            '*auth/me' => Http::response(self::ADMIN),
            '*organizations?limit=50' => Http::response(['data' => [], 'next_cursor' => null]),
            '*users*' => Http::response(['data' => [], 'next_cursor' => null]),
            '*api/v1/instance' => $instance,
        ]);
    }

    public function test_shell_exposes_the_instance_name_for_the_page_title(): void
    {
        $this->fakeShell(Http::response(self::INSTANCE));

        $this->withSession($this->authed())->get('/users')
            ->assertInertia(fn (Assert $page) => $page->where('shell.instanceName', 'Tarantula NOC'));
    }

    public function test_shell_falls_back_to_the_default_when_the_server_has_no_instance_settings(): void
    {
        $this->fakeShell(Http::response(['code' => 'not_found'], 404));

        $this->withSession($this->authed())->get('/users')
            ->assertOk()
            ->assertInertia(fn (Assert $page) => $page->where('shell.instanceName', null));
    }
}
