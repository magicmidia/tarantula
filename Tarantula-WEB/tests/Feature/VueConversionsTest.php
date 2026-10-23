<?php

namespace Tests\Feature;

use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Onde o Vue CONVERTE o que o formulário guarda antes de enviar (tags -> lista, custom_fields -> objeto, datas ->
 * segundos Unix, só o que mudou), o PHP espera exatamente o resultado da conversão. Estes testes leem a função do
 * .vue que monta o payload e exigem a conversão; remover o `transform` ou a conversão quebra aqui, não só no navegador.
 * Onde NÃO há conversão, exigem que ninguém a introduza (ex.: um transform que tire password_confirmation).
 */
class VueConversionsTest extends TestCase
{
    private function fn(string $file, string $name): string
    {
        return $this->vueFunction($file, $name);
    }

    public function test_asset_submit_converts_tags_and_custom_fields_with_transform(): void
    {
        $submit = $this->fn('Pages/Assets/Index.vue', 'submitAsset');

        // Criação e edição: os DOIS caminhos passam pelo transform.
        $this->assertStringContainsString('form.transform(() => payload).patch(', $submit);
        $this->assertStringContainsString('form.transform(() => payload).post(', $submit);
        $this->assertStringContainsString('tags: form.tags.split', $submit, 'tags precisam sair como lista (o PHP exige array)');
        $this->assertStringContainsString('custom_fields: customFields', $submit, 'custom_fields precisa sair como objeto (o PHP exige array/objeto JSON)');
        $this->assertStringContainsString('JSON.parse(form.custom_fields', $submit);
    }

    public function test_schedule_submit_converts_numbers_and_dates_to_the_unix_seconds_the_php_expects(): void
    {
        $submit = $this->fn('Pages/StatusSchedules/Index.vue', 'submit');

        $this->assertStringContainsString('transform(', $submit);
        foreach (['port: Number(form.port)', 'interval_seconds: Number(form.interval_seconds)', 'timeout_millis: Number(form.timeout_millis)',
            'next_due_at_unix_seconds: nextDue', 'expires_at_unix_seconds: expires', 'agent_instance_id: form.agent_instance_id', 'asset_id: form.asset_id'] as $conversion) {
            $this->assertStringContainsString($conversion, $submit);
        }
        $this->assertStringContainsString('Math.floor(new Date(form.next_due_at).getTime() / 1000)', $submit);
    }

    public function test_general_settings_sends_only_what_changed_through_transform(): void
    {
        $submit = $this->fn('Pages/Settings/General.vue', 'submit');

        $this->assertStringContainsString('transform(', $submit);
        $this->assertStringContainsString('revision: data.revision', $submit);
        $this->assertStringContainsString('idempotency_key: data.idempotency_key', $submit);
        $this->assertStringContainsString('changes.value.map', $submit);
    }

    public function test_installation_form_submit_builds_the_payload_the_php_expects(): void
    {
        $submit = $this->vueFunction('Components/PasswordCheckSettingsForm.vue', 'submit');
        foreach (['revision: data.revision', 'idempotency_key: data.idempotency_key', 'changes.value.map', "patch('/settings/security/password-check'", "=== '' ? null"] as $needle) {
            $this->assertStringContainsString($needle, $submit, "PasswordCheckSettingsForm.vue submit() não monta mais `$needle`");
        }
        $this->assertStringContainsString('Number(data[key])', $submit, 'timeout_ms precisa sair como número (o PHP exige inteiro)');
        $source = (string) file_get_contents(resource_path('js/Components/PasswordCheckSettingsForm.vue'));
        foreach (["'endpoint'", "'timeout_ms'"] as $key) {
            $this->assertStringContainsString($key, $source);
        }
    }

    public function test_switch_panel_sends_enabled_revision_and_a_content_derived_key(): void
    {
        $toggle = $this->vueFunction('Components/PasswordCheckPanel.vue', 'toggle');
        foreach (['enabled: next', 'revision: check.revision', 'idempotency_key: key', '/password-check`', 'router.patch(', 'idempotencyKey(scope, { enabled: next, revision: check.revision })'] as $needle) {
            $this->assertStringContainsString($needle, $toggle, "PasswordCheckPanel.vue toggle() não monta mais `$needle`");
        }
        // O interruptor só muda com a resposta do SERVER: o valor digitado é desfeito antes de enviar.
        $this->assertStringContainsString('input.checked = check?.enabled === true', $toggle);
        $this->assertStringContainsString('window.confirm(confirmEnable(check.affected_accounts))', $toggle, 'ligar muda quem precisa trocar a senha: pede confirmação com o número do SERVER');
    }

    public function test_security_form_keeps_the_fields_only_when_the_check_is_unavailable(): void
    {
        $submit = $this->vueFunction('Pages/Settings/Security.vue', 'submit');
        $this->assertStringContainsString('errors.value.password_check', $submit);
        $this->assertStringContainsString("form.post('/account/password'", $submit);
    }

    public static function plainSubmits(): array
    {
        return [
            'criar conta (A1)' => ['Pages/Users/Index.vue', 'createUser', "form.post('/users'"],
            'criar organização' => ['Components/OrganizationsPanel.vue', 'createOrganization', "form.post('/organizations'"],
            'criar vínculo' => ['Pages/Organizations/Members.vue', 'addMember', 'createForm.post('],
            'alterar vínculo' => ['Pages/Organizations/Members.vue', 'saveMember', 'updateForm.patch('],
            'emitir grant' => ['Pages/AgentEnrollment/Index.vue', 'issueGrant', 'form.post('],
            'trocar senha' => ['Pages/Settings/Security.vue', 'submit', "form.post('/account/password'"],
            'rotacionar TOTP' => ['Pages/Settings/Security.vue', 'rotateTotp', "rotation.post('/account/totp'"],
            'login' => ['Pages/Auth/Login.vue', 'submit', "form.post('/login'"],
        ];
    }

    /** Sem conversão no Vue: o que o formulário tem é o que o PHP valida (inclusive *_confirmation). */
    #[DataProvider('plainSubmits')]
    public function test_forms_without_conversion_post_their_fields_as_they_are(string $file, string $function, string $call): void
    {
        $submit = $this->fn($file, $function);

        $this->assertStringContainsString($call, $submit);
        $this->assertStringNotContainsString('transform(', $submit, "$function não pode transformar o payload (o PHP espera o formulário inteiro)");
    }

    public function test_content_derived_idempotency_key_is_used_by_the_creating_forms(): void
    {
        foreach ([
            ['Pages/Users/Index.vue', 'createUser', "idempotencyKey('user-create'"],
            ['Components/OrganizationsPanel.vue', 'createOrganization', "idempotencyKey('organization-create'"],
            ['Pages/Organizations/Members.vue', 'addMember', 'idempotencyKey(scope'],
            ['Pages/Assets/Index.vue', 'submitAsset', 'idempotencyKey(scope'],
            ['Pages/StatusSchedules/Index.vue', 'submit', 'idempotencyKey(scope'],
        ] as [$file, $function, $needle]) {
            $body = $this->fn($file, $function);
            $this->assertStringContainsString($needle, $body, "$function deve derivar a chave do conteúdo");
            $this->assertStringContainsString('await idempotencyKey(', $body, "$function deve esperar a chave (SHA-256 assíncrono) antes de enviar");
            $this->assertStringContainsString('forgetIdempotencyKey(', $body, "$function deve esquecer a chave após o sucesso");
        }
        // O código TOTP muda a cada 30 s e o SERVER confere o replay antes dele: fica fora da impressão digital da conta.
        $this->assertStringContainsString('totp_code: _code', $this->fn('Pages/Users/Index.vue', 'createUser'));
    }

    /** DEC-103: a barra inferior móvel só leva itens habilitados (com destino), e Usuários só para quem o vê. */
    public function test_mobile_nav_only_has_enabled_items_and_hides_users_from_non_global_administrators(): void
    {
        $source = (string) file_get_contents(resource_path('js/Components/AppLayout.vue'));

        $this->assertSame(1, preg_match('/const MOBILE_KEYS: NavKey\[\] = \[(.*?)\];/', $source, $keys));
        $mobile = array_map(fn (string $key) => trim($key, " '"), explode(',', $keys[1]));
        $this->assertSame(['overview', 'devices', 'schedules', 'users', 'settings'], $mobile);

        $this->assertSame(1, preg_match('/const hrefs = computed.*?\}\)\);/s', $source, $hrefs));
        foreach ($mobile as $key) {
            $this->assertMatchesRegularExpression('/\b'.$key.': /', $hrefs[0], "$key precisa de destino para entrar na barra móvel");
        }
        // O item Usuários sai de `items` (e, portanto, da barra) para quem não é administrador global; a barra não o recoloca.
        $this->assertStringContainsString("item.key !== 'users' || props.user?.is_global_administrator", $source);
        $this->assertStringContainsString('items.value.filter((item) => MOBILE_KEYS.includes(item.key))', $source);
    }

    /** Sem sessão (logout, expiração, senha/TOTP trocados) nenhuma chave de idempotência da sessão anterior sobrevive. */
    public function test_login_screen_clears_the_remembered_idempotency_keys(): void
    {
        $source = (string) file_get_contents(resource_path('js/Pages/Auth/Login.vue'));

        $this->assertStringContainsString('onMounted(clearIdempotencyKeys)', $source);
    }
}
