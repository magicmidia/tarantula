<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\Http;
use Inertia\Testing\AssertableInertia as Assert;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Segundo fator obrigatório por organização (07-T21, dívida da DEC-139). O SERVER é falso: quem altera, a prova fresca e o
 * bloqueio dos membros são dele. Aqui: o que a WEB lê (estado por organização), o que envia (corpo, cabeçalhos, a prova uma
 * vez) e como traduz as recusas sem afirmar sucesso.
 */
class SecondFactorPolicyTest extends TestCase
{
    private const TOKEN = 'sf-token-0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab';

    private const ADMIN = ['id' => 'a-1', 'username' => 'root', 'display_name' => 'Root', 'is_global_administrator' => true, 'must_change_password' => false, 'mfa_enabled' => true];

    private function asUser(): static
    {
        return $this->withSession(['server_token' => self::TOKEN]);
    }

    public function test_the_organizations_page_reads_each_policy_from_the_server(): void
    {
        $list = ['data' => [
            ['id' => 'org-a', 'name' => 'A', 'status' => 'active', 'revision' => 1],
            ['id' => 'org-b', 'name' => 'B', 'status' => 'active', 'revision' => 1],
            ['id' => 'org-c', 'name' => 'C', 'status' => 'active', 'revision' => 1],
            ['id' => 'org-d', 'name' => 'D', 'status' => 'active', 'revision' => 1],
        ], 'next_cursor' => null];
        Http::fake([
            '*auth/me' => Http::response(self::ADMIN),
            '*org-a/second-factor-policy' => Http::response(['organization_id' => 'org-a', 'required' => true, 'revision' => 3, 'updated_at_unix_seconds' => 1, 'members_without_factor' => 2]),
            '*org-b/second-factor-policy' => Http::response(['code' => 'forbidden'], 403),
            '*org-c/second-factor-policy' => Http::response(['code' => 'organization_second_factor_required'], 403),
            '*org-d/second-factor-policy' => Http::response(['code' => 'oops'], 500),
            '*password-check' => Http::response(['code' => 'forbidden'], 403),
            '*api/v1/organizations?*' => Http::response($list),
        ]);

        $this->asUser()->get('/settings/organizations')->assertInertia(fn (Assert $page) => $page
            ->component('Settings/Organizations')
            ->where('secondFactorPolicies.org-a', ['state' => 'ready', 'required' => true, 'revision' => 3, 'members_without_factor' => 2])
            ->where('secondFactorPolicies.org-b', ['state' => 'forbidden'])
            ->where('secondFactorPolicies.org-c', ['state' => 'blocked'])
            ->where('secondFactorPolicies.org-d', ['state' => 'unavailable']));
    }

    public function test_turning_it_on_sends_the_policy_with_revision_idempotency_and_the_proof_once(): void
    {
        Http::fake(['*' => Http::response(['organization_id' => 'org-a', 'required' => true, 'revision' => 4, 'updated_at_unix_seconds' => 1, 'members_without_factor' => 0])]);

        $this->asUser()->from('/settings/organizations')
            ->patch('/organizations/org-a/second-factor-policy', ['required' => true, 'revision' => 3, 'idempotency_key' => 'sfpolicy-key-0001', 'totp_code' => '123456'])
            ->assertRedirect('/settings/organizations')
            ->assertSessionHas('success', 'Segundo fator obrigatório na organização, conforme o SERVER.');

        Http::assertSent(fn ($request) => $request->method() === 'PATCH'
            && str_ends_with($request->url(), '/api/v1/organizations/org-a/second-factor-policy')
            && $request->header('If-Match') === ['"3"']
            && $request->header('Idempotency-Key') === ['sfpolicy-key-0001']
            && $request->data() === ['required' => true, 'totp_code' => '123456']);
    }

    public function test_turning_it_off_with_the_password_of_an_account_without_the_factor(): void
    {
        Http::fake(['*' => Http::response(['organization_id' => 'org-a', 'required' => false, 'revision' => 5, 'updated_at_unix_seconds' => 1, 'members_without_factor' => 0])]);

        $this->asUser()->patch('/organizations/org-a/second-factor-policy', ['required' => false, 'revision' => 4, 'idempotency_key' => 'sfpolicy-key-0002', 'current_password' => 'senha-atual-1'])
            ->assertSessionHas('success', 'Segundo fator opcional na organização, conforme o SERVER.');
        Http::assertSent(fn ($request) => $request->data() === ['required' => false, 'current_password' => 'senha-atual-1']);
    }

    public function test_the_shape_is_validated_before_calling_the_server_and_the_proof_never_comes_back(): void
    {
        Http::fake();
        $base = ['required' => true, 'revision' => 1, 'idempotency_key' => 'sfpolicy-key-0003', 'totp_code' => '123456'];

        foreach ([['required' => 'talvez'], ['required' => null], ['revision' => 0], ['idempotency_key' => 'curta'], ['totp_code' => '12345'], ['totp_code' => 'abcdef']] as $override) {
            $response = $this->asUser()->patch('/organizations/org-a/second-factor-policy', $override + $base);
            $response->assertSessionHasErrors('second_factor');
            $this->assertStringNotContainsString('123456', json_encode(session('errors')->getBag('default')->all()));
        }
        $this->asUser()->patch('/organizations/.hidden/second-factor-policy', $base)->assertNotFound();

        Http::assertNothingSent();
    }

    /** @return array<string,array{0:int,1:array<string,string>,2:string}> */
    public static function failures(): array
    {
        return [
            'o fator de quem altera está desligado' => [403, ['code' => 'mfa_required'], 'não vale para ligar'],
            'a organização exige e o fator está desligado' => [403, ['code' => 'organization_second_factor_required'], 'exige o segundo fator'],
            'prova errada ou repetida' => [403, ['code' => 'reauthentication_failed'], 'errado ou já foi usado'],
            'sem permissão' => [403, ['code' => 'forbidden'], 'administrador global ou da organização'],
            'tentativas demais' => [429, ['code' => 'reauthentication_locked'], 'Tentativas demais'],
            'organização inexistente' => [404, ['code' => 'not_found'], 'não existe'],
            'chave reutilizada' => [409, ['code' => 'idempotency_conflict'], 'chave de operação'],
            'revisão velha' => [412, ['code' => 'revision_conflict'], 'alterada por outra pessoa'],
        ];
    }

    /** @param  array<string,string>  $problem */
    #[DataProvider('failures')]
    public function test_refusals_do_not_claim_success(int $status, array $problem, string $expected): void
    {
        Http::fake(['*' => Http::response($problem, $status)]);

        $response = $this->asUser()->patch('/organizations/org-a/second-factor-policy', ['required' => true, 'revision' => 1, 'idempotency_key' => 'sfpolicy-key-0004', 'totp_code' => '654321']);

        $response->assertSessionHasErrors('second_factor')->assertSessionMissing('success');
        $this->assertStringContainsString($expected, session('errors')->first('second_factor'));
    }

    public function test_a_server_failure_is_reported_as_uncertain(): void
    {
        Http::fake(['*' => Http::response(['code' => 'x'], 500)]);

        $this->asUser()->patch('/organizations/org-a/second-factor-policy', ['required' => true, 'revision' => 1, 'idempotency_key' => 'sfpolicy-key-0005', 'totp_code' => '654321'])
            ->assertSessionHasErrors('second_factor')->assertSessionMissing('success');
    }
}
