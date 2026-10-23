<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\Http;
use Illuminate\Testing\TestResponse;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/** Organizações (01R-T11): renomear com If-Match; o nome duplicado volta como erro do campo. */
class OrganizationRenameTest extends TestCase
{
    private const TOKEN = 'rename-token-0123456789abcdef0123456789abcdef0123456789abcdef012345';

    private function authed(): array
    {
        return ['server_token' => self::TOKEN];
    }

    private function rename(array $payload = []): TestResponse
    {
        return $this->withSession($this->authed())->from('/settings/organizations')
            ->patch('/organizations/org-1/name', $payload + ['name' => 'Nome Novo', 'revision' => 4, 'idempotency_key' => 'org-rename-0001']);
    }

    public function test_rename_sends_the_name_with_the_revision_and_returns_where_the_person_was(): void
    {
        Http::fake(['*' => Http::response(['id' => 'org-1', 'name' => 'Nome Novo', 'status' => 'active', 'revision' => 5])]);

        $this->rename()->assertRedirect('/settings/organizations')->assertSessionHas('success', 'Organização renomeada pelo SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH'
            && $request->url() === 'http://127.0.0.1:8080/api/v1/organizations/org-1'
            && $request->hasHeader('If-Match', '"4"')
            && $request->hasHeader('Idempotency-Key', 'org-rename-0001')
            && $request->data() === ['name' => 'Nome Novo']);
    }

    public function test_a_duplicate_name_is_a_field_error_not_a_generic_failure(): void
    {
        Http::fake(['*' => Http::response(['code' => 'organization_name_exists'], 409)]);

        $this->rename()->assertSessionHasErrors(['name' => 'Já existe uma organização com este nome (maiúsculas e minúsculas não diferenciam).']);
    }

    public function test_server_field_errors_land_on_the_name(): void
    {
        Http::fake(['*' => Http::response(['code' => 'invalid_request', 'errors' => ['name' => 'invalid_format']], 400)]);

        $this->rename()->assertSessionHasErrors(['name' => 'Formato inválido.']);
    }

    public static function problems(): array
    {
        return [
            'sem permissão' => [403, 'Somente um administrador global pode renomear organizações.'],
            'inexistente' => [404, 'A organização não existe nesta instalação.'],
            'revisão antiga' => [412, 'A organização foi alterada desde a leitura. Atualize a lista.'],
            'revisão ausente' => [428, 'A organização foi alterada desde a leitura. Atualize a lista.'],
            'chave reutilizada' => [409, 'A chave de operação foi reutilizada com dados diferentes. Recarregue a página e tente de novo.'],
        ];
    }

    #[DataProvider('problems')]
    public function test_each_refusal_is_explained(int $status, string $message): void
    {
        Http::fake(['*' => Http::response(['code' => 'problem'], $status)]);

        $this->rename()->assertSessionHasErrors(['organization' => $message]);
    }

    public function test_a_server_failure_is_never_reported_as_not_renamed(): void
    {
        Http::fake(['*' => Http::response(['code' => 'unavailable'], 503)]);

        $this->rename()->assertSessionHasErrors('organization');
        $this->assertStringContainsString('pode ter aplicado', session('errors')->first('organization'));
    }

    public function test_an_expired_session_goes_to_login(): void
    {
        Http::fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->rename()->assertRedirect('/login');
    }

    public function test_shape_is_checked_before_the_server_is_called(): void
    {
        Http::fake();

        $this->rename(['name' => ''])->assertSessionHasErrors('name');
        $this->rename(['name' => str_repeat('a', 161)])->assertSessionHasErrors('name');
        $this->rename(['revision' => 0])->assertSessionHasErrors('revision');

        Http::assertNothingSent();
    }
}
