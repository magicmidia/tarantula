<?php

namespace Tests\Feature;

use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Contrato do harness visual (tests/visual/README.md): cada tela declara data-screen-label
 * com o texto exato do mockup. As telas são renderizadas no navegador, então o contrato é
 * verificado no código-fonte do componente que contém o elemento raiz da tela.
 */
class ScreenLabelContractTest extends TestCase
{
    public static function screens(): array
    {
        return [
            'visao-geral' => ['Pages/Overview/Index.vue', 'Visão geral'],
            'dispositivos' => ['Pages/Assets/Index.vue', 'Dispositivos'],
            'usuarios' => ['Pages/Users/Index.vue', 'Usuários e permissões'],
            'membros' => ['Pages/Organizations/Members.vue', 'Usuários e permissões'],
            'configuracoes' => ['Components/SettingsLayout.vue', 'Configurações'],
            'login' => ['Pages/Auth/Login.vue', 'Login'],
        ];
    }

    #[DataProvider('screens')]
    public function test_screen_root_declares_the_mockup_label(string $file, string $label): void
    {
        $source = file_get_contents(resource_path('js/'.$file));

        $this->assertStringContainsString('data-screen-label="'.$label.'"', $source);
    }

    public function test_every_settings_page_is_rendered_inside_the_labelled_settings_layout(): void
    {
        foreach (glob(resource_path('js/Pages/Settings/*.vue')) as $page) {
            $this->assertStringContainsString('<SettingsLayout', file_get_contents($page), basename($page));
        }
        $this->assertStringContainsString('<SettingsLayout', file_get_contents(resource_path('js/Pages/AgentEnrollment/Index.vue')));
    }
}
