<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\Http;
use Tests\Concerns\ReadsVueForms;
use Tests\TestCase;

/**
 * Contrato Vue -> PHP da trilha W1 (lição de A1/A2). Cada caso confere (1) que o formulário do componente tem as chaves
 * que o teste usa, (2) que a função que monta o envio faz a conversão que o PHP espera e (3) que o PHP aceita e repassa ao
 * SERVER exatamente o corpo que o componente envia, como o Inertia o envia (JSON + X-Inertia).
 */
class AccessVueContractTest extends TestCase
{
    use ReadsVueForms;

    private const TOKEN = 'access-contract-token-0123456789abcdef0123456789abcdef0123456789ab';

    private function send(string $method, string $uri, array $payload)
    {
        return $this->inertiaRequest($method, $uri, $payload, self::TOKEN);
    }

    public function test_profile_form_sends_only_the_changes_plus_revision_and_key_to_both_endpoints(): void
    {
        $file = 'Components/AccessProfileForm.vue';
        $this->assertSame(['display_name', 'email', 'idempotency_key', 'revision'], $this->vueFormKeys($file));
        $submit = $this->vueFunction($file, 'submit');
        foreach (['...sent, revision: props.account.revision, idempotency_key: key', '.patch(props.endpoint', 'await idempotencyKey(props.scope', 'forgetIdempotencyKey(props.scope'] as $needle) {
            $this->assertStringContainsString($needle, $submit, "AccessProfileForm submit() não monta mais `$needle`");
        }
        // Só o que mudou: cada campo entra por comparação com a conta lida.
        $source = (string) file_get_contents(resource_path('js/'.$file));
        $this->assertStringContainsString('form.display_name !== props.account.display_name', $source);
        $this->assertStringContainsString("form.email !== (props.account.email ?? '')", $source);

        Http::fake(['*' => Http::response(['id' => 'u-2', 'revision' => 4])]);
        $changed = ['display_name' => 'Outro Nome', 'revision' => 3, 'idempotency_key' => '6f1c1c5e-0000-4000-8000-0000000000a1'];
        $this->send('PATCH', '/users/u-2/profile', $changed)->assertRedirect()->assertSessionHasNoErrors();
        $this->send('PATCH', '/account/profile', ['email' => '', 'revision' => 3, 'idempotency_key' => '6f1c1c5e-0000-4000-8000-0000000000a2'])->assertRedirect('/settings/security')->assertSessionHasNoErrors();

        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && str_ends_with($request->url(), '/api/v1/users/u-2') && $request->data() === ['display_name' => 'Outro Nome'] && $request->hasHeader('If-Match', '"3"'));
        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && str_ends_with($request->url(), '/api/v1/auth/me') && $request->data() === ['email' => null]);
    }

    public function test_the_two_screens_wire_the_profile_form_to_the_routes_that_exist(): void
    {
        $users = (string) file_get_contents(resource_path('js/Pages/Users/Show.vue'));
        $security = (string) file_get_contents(resource_path('js/Pages/Settings/Security.vue'));

        $this->assertStringContainsString(':endpoint="`${base}/profile`"', $users);
        $this->assertStringContainsString('endpoint="/account/profile"', $security);
        $this->assertSame('/users/u-2/profile', route('users.profile.update', 'u-2', absolute: false));
        $this->assertSame('/account/profile', route('account.profile.update', absolute: false));
    }

    public function test_grant_creation_sends_the_converted_payload_the_php_validates(): void
    {
        $file = 'Components/AccessGrantsPanel.vue';
        $this->assertSame(['capability', 'idempotency_key', 'reason', 'scope_kind', 'scope_value', 'user_id', 'valid_until'], $this->vueFormKeys($file, 0));
        $create = $this->vueFunction($file, 'createGrant');
        foreach (['fromLocalInput(form.valid_until)', 'valid_until_unix_seconds: until', "scope_value: form.scope_kind === 'organization' ? null : form.scope_value", 'form.transform(() => ({ ...payload, idempotency_key: key }))', '/operator-grants`', 'await idempotencyKey(scope, payload)', 'forgetIdempotencyKey(scope)'] as $needle) {
            $this->assertStringContainsString($needle, $create, "createGrant() não monta mais `$needle`");
        }

        Http::fake(['*' => Http::response(['id' => 'g-1'], 201)]);
        // O corpo ENVIADO: o `valid_until` do formulário vira `valid_until_unix_seconds`; organização envia scope_value null.
        $this->send('POST', '/organizations/org-1/operator-grants', [
            'user_id' => 'u-3', 'capability' => 'collection.run', 'scope_kind' => 'organization', 'scope_value' => null,
            'valid_until_unix_seconds' => 1_777_086_400, 'reason' => 'Coleta semanal', 'idempotency_key' => '6f1c1c5e-0000-4000-8000-0000000000b1',
        ])->assertRedirect('/organizations/org-1/members')->assertSessionHasNoErrors();
        $this->send('POST', '/organizations/org-1/operator-grants', [
            'user_id' => 'u-3', 'capability' => 'collection.run', 'scope_kind' => 'tag', 'scope_value' => 'lab',
            'valid_until_unix_seconds' => 1_777_086_400, 'reason' => 'Coleta semanal', 'idempotency_key' => '6f1c1c5e-0000-4000-8000-0000000000b2',
        ])->assertSessionHasNoErrors();

        Http::assertSent(fn ($request) => $request['scope'] === ['kind' => 'organization'] && ! isset($request['scope_kind']) && ! isset($request['scope_value']));
        Http::assertSent(fn ($request) => $request['scope'] === ['kind' => 'tag', 'tag' => 'lab']);
    }

    public function test_grant_edit_and_revoke_payloads_match_the_forms(): void
    {
        $file = 'Components/AccessGrantsPanel.vue';
        $this->assertSame(['idempotency_key', 'reason', 'revision', 'valid_until'], $this->vueFormKeys($file, 1));
        $save = $this->vueFunction($file, 'saveEdit');
        foreach (['...editChanges.value, revision: grant.revision', 'edit.transform(() => ({ ...sent, idempotency_key: key }))', '.patch(`${base.value}/operator-grants/'] as $needle) {
            $this->assertStringContainsString($needle, $save, "saveEdit() não monta mais `$needle`");
        }
        $revoke = $this->vueFunction($file, 'revoke');
        foreach (['router.delete(', 'data: { revision: grant.revision, idempotency_key: key }', 'await idempotencyKey(scope, { revision: grant.revision })'] as $needle) {
            $this->assertStringContainsString($needle, $revoke, "revoke() não monta mais `$needle`");
        }
        $source = (string) file_get_contents(resource_path('js/'.$file));
        $this->assertStringContainsString('changes.valid_until_unix_seconds = until', $source);
        $this->assertStringContainsString('changes.reason = edit.reason', $source);

        Http::fake(['*' => Http::response(['id' => 'g-1', 'revision' => 4])]);
        $this->send('PATCH', '/organizations/org-1/operator-grants/g-1', ['valid_until_unix_seconds' => 1_777_090_000, 'reason' => 'Novo motivo', 'revision' => 3, 'idempotency_key' => '6f1c1c5e-0000-4000-8000-0000000000b3'])
            ->assertRedirect('/organizations/org-1/members')->assertSessionHasNoErrors();
        $this->send('DELETE', '/organizations/org-1/operator-grants/g-1', ['revision' => 3, 'idempotency_key' => '6f1c1c5e-0000-4000-8000-0000000000b4'])
            ->assertRedirect('/organizations/org-1/members')->assertSessionHasNoErrors();

        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && $request->data() === ['valid_until_unix_seconds' => 1_777_090_000, 'reason' => 'Novo motivo'] && $request->hasHeader('If-Match', '"3"'));
        Http::assertSent(fn ($request) => $request->method() === 'DELETE' && $request->hasHeader('If-Match', '"3"'));
    }

    public function test_rename_payload_matches_the_panel_form(): void
    {
        $file = 'Components/OrganizationsPanel.vue';
        // useForm #0 = criar (já coberto por VueContractTest); #1 = renomear.
        $this->assertSame(['idempotency_key', 'name', 'revision'], $this->vueFormKeys($file, 1));
        $rename = $this->vueFunction($file, 'renameOrganization');
        foreach (['{ name: rename.name, revision: organization.revision }', 'rename.transform(() => ({ ...sent, idempotency_key: key }))', '/name`', 'await idempotencyKey(scope, sent)'] as $needle) {
            $this->assertStringContainsString($needle, $rename, "renameOrganization() não monta mais `$needle`");
        }

        Http::fake(['*' => Http::response(['id' => 'o1', 'name' => 'Nova', 'status' => 'active', 'revision' => 2])]);
        $this->send('PATCH', '/organizations/o1/name', ['name' => 'Nova', 'revision' => 1, 'idempotency_key' => '6f1c1c5e-0000-4000-8000-0000000000c1'])
            ->assertRedirect()->assertSessionHasNoErrors();

        Http::assertSent(fn ($request) => $request->method() === 'PATCH' && $request->data() === ['name' => 'Nova'] && $request->hasHeader('If-Match', '"1"'));
    }

    public function test_session_screens_call_the_routes_that_exist(): void
    {
        $security = (string) file_get_contents(resource_path('js/Pages/Settings/Security.vue'));
        $show = (string) file_get_contents(resource_path('js/Pages/Users/Show.vue'));
        $list = (string) file_get_contents(resource_path('js/Components/AccessSessionList.vue'));

        $this->assertStringContainsString('`/account/sessions/${encodeURIComponent(id)}`', $security);
        $this->assertStringContainsString("url: '/account/sessions/revoke-others', method: 'post'", $security);
        $this->assertStringContainsString('`${base}/sessions/${encodeURIComponent(id)}`', $show);
        $this->assertStringContainsString("url: `\${base}/sessions`, method: 'delete'", $show);
        $this->assertStringContainsString('router.delete(props.itemUrl(session.id)', $list);
        $this->assertStringContainsString('router.delete(props.bulk.url', $list);
        $this->assertStringContainsString('router.post(props.bulk.url', $list);

        $sessionId = '11111111-2222-4333-8444-555555555555';
        Http::fake(['*' => Http::response('', 204)]);
        $this->send('DELETE', "/account/sessions/$sessionId", [])->assertRedirect('/settings/security');
        $this->send('POST', '/account/sessions/revoke-others', [])->assertRedirect('/settings/security');
        $this->send('DELETE', "/users/u-2/sessions/$sessionId", [])->assertRedirect('/users/u-2');
        $this->send('DELETE', '/users/u-2/sessions', [])->assertRedirect('/users/u-2');
    }

    public function test_the_role_list_lives_only_in_the_server_catalog(): void
    {
        // Os nomes dos papéis e suas permissões vêm de GET /roles: nenhum componente de acesso os repete.
        $files = array_merge(
            glob(resource_path('js/Components/Access*.vue')),
            glob(resource_path('js/Pages/Users/*.vue')),
            [resource_path('js/Pages/Organizations/Members.vue'), resource_path('js/lib/labels.ts')],
            glob(resource_path('js/lib/access*.ts')),
        );
        foreach ($files as $file) {
            $source = (string) file_get_contents($file);
            foreach (['Administrador da organização', "'Leitor'", '>Leitor<', 'Operador', "'Administrador global'", '>Administrador global<', 'ROLE_CARDS', 'LOCAL_ROLES'] as $literal) {
                $this->assertStringNotContainsString($literal, preg_replace('~//.*$~m', '', $source), basename($file)." repete o papel `$literal`; use o catálogo (GET /roles)");
            }
        }
        $this->assertFileDoesNotExist(resource_path('js/lib/roles.ts'));
        $this->assertFileDoesNotExist(resource_path('js/Components/RoleCards.vue'));
    }

    public function test_no_mockup_data_in_the_screens_of_this_track(): void
    {
        $blocked = ['core-sw-01', 'acc-sw-17', 'Ana Souza', 'worker-01', 'v0.0.8', 'netops', 'HashiCorp Vault'];
        $files = array_merge(glob(resource_path('js/Components/Access*.vue')), glob(resource_path('js/Pages/Users/*.vue')), [resource_path('js/Pages/Organizations/Members.vue'), resource_path('js/Pages/Settings/Security.vue'), resource_path('js/Components/OrganizationsPanel.vue')]);
        foreach ($files as $file) {
            foreach ($blocked as $literal) {
                $this->assertStringNotContainsString($literal, (string) file_get_contents($file), basename($file));
            }
        }
    }
}
