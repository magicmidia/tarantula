<?php

namespace Tests\Unit;

use PHPUnit\Framework\TestCase;

/**
 * Os tokens do mockup vivem em docs/design/assets/tokens.json e são repetidos em app.css
 * (necessário para aplicar tema/densidade antes da primeira pintura). Este teste impede a divergência.
 */
class DesignTokensTest extends TestCase
{
    /** @return array<string, string> */
    private function cssBlock(string $css, string $selector): array
    {
        $this->assertSame(1, preg_match('/'.preg_quote($selector, '/').'\s*\{([^}]*)\}/', $css, $match), "Bloco $selector ausente em app.css");
        preg_match_all('/(--[a-z0-9-]+)\s*:\s*([^;]+);/', $match[1], $pairs, PREG_SET_ORDER);

        return array_column($pairs, 2, 1);
    }

    private function luminance(string $hex): float
    {
        $this->assertMatchesRegularExpression('/^#[0-9A-Fa-f]{6}$/', $hex);
        $channel = fn (int $start): float => ($c = hexdec(substr($hex, $start, 2)) / 255) <= 0.03928 ? $c / 12.92 : (($c + 0.055) / 1.055) ** 2.4;

        return 0.2126 * $channel(1) + 0.7152 * $channel(3) + 0.0722 * $channel(5);
    }

    private function contrast(string $a, string $b): float
    {
        [$x, $y] = [$this->luminance($a), $this->luminance($b)];

        return (max($x, $y) + 0.05) / (min($x, $y) + 0.05);
    }

    /**
     * DEC-100: o mockup reprova AA no tema claro (pills 2,4-3,5:1; botão primário 3,3:1). Só o TEXTO das pills e o
     * preenchimento do botão são derivados; fundos, bordas e marca continuam os do mockup (testado acima).
     * Este teste garante que os derivados (e o anel de foco) cumprem o mínimo nos dois temas.
     */
    public function test_dec_100_derived_tokens_meet_wcag_aa_in_both_themes(): void
    {
        $css = (string) file_get_contents(dirname(__DIR__, 2).'/resources/css/app.css');
        $light = $this->cssBlock($css, ':root');
        $dark = $this->cssBlock($css, ':root[data-theme="dark"]');
        $resolve = function (array $theme, array $fallback, string $name) use (&$resolve): string {
            $value = trim($theme[$name] ?? $fallback[$name]);

            return preg_match('/^var\((--[a-z0-9-]+)\)$/', $value, $m) ? $resolve($theme, $fallback, $m[1]) : $value;
        };

        foreach ([['light', $light, $light], ['dark', $dark, $light]] as [$name, $theme, $fallback]) {
            $color = fn (string $token) => $resolve($theme, $fallback, $token);
            $text = [['ok', 'okbg'], ['warn', 'warnbg'], ['info', 'infobg'], ['err', 'errbg']];
            foreach ($text as [$tone, $background]) {
                $this->assertGreaterThanOrEqual(4.5, $this->contrast($color("--$tone-text"), $color("--$background")), "$name: texto $tone sobre $background");
            }
            $this->assertGreaterThanOrEqual(4.5, $this->contrast($color('--err-text'), $color('--card')), "$name: texto de erro sobre o cartão");
            $this->assertGreaterThanOrEqual(4.5, $this->contrast($color('--err-text'), $color('--bg')), "$name: texto de erro sobre o fundo");
            $this->assertGreaterThanOrEqual(4.5, $this->contrast($color('--prifg'), $color('--btn-pri')), "$name: botão primário em repouso");
            $this->assertGreaterThanOrEqual(4.5, $this->contrast($color('--prifg'), $color('--btn-prih')), "$name: botão primário em hover");
            $this->assertGreaterThanOrEqual(3.0, $this->contrast($color('--pri'), $color('--card')), "$name: anel de foco sobre o cartão");
            $this->assertGreaterThanOrEqual(3.0, $this->contrast($color('--pri'), $color('--bg')), "$name: anel de foco sobre o fundo");
            // Sobre --sec (linha com hover, painel de inscrição) o --pri do claro dá 2,90:1: lá o anel usa --prih.
            $this->assertGreaterThanOrEqual(3.0, $this->contrast($color('--prih'), $color('--sec')), "$name: anel de foco (--prih) sobre --sec");
        }
        $this->assertStringContainsString('outline: 2px solid var(--ring)', $css, 'anel de foco sólido');
        $this->assertMatchesRegularExpression('/\.row:hover,\s*\.enrollment-panel\s*\{\s*--ring:\s*var\(--prih\)/', $css, 'anel sobre --sec usa --prih');
    }

    /** O app.css precisa USAR os tokens derivados; sem isso os contrastes calculados acima não chegam à tela. */
    public function test_dec_100_derived_tokens_are_the_ones_the_components_use(): void
    {
        $css = (string) file_get_contents(dirname(__DIR__, 2).'/resources/css/app.css');

        $this->assertMatchesRegularExpression('/\.ui-btn-primary\s*\{[^}]*background:\s*var\(--btn-pri\)/', $css);
        $this->assertMatchesRegularExpression('/\.ui-btn-primary:hover:not\(:disabled\)\s*\{[^}]*background:\s*var\(--btn-prih\)/', $css);
        foreach (['ok', 'warn', 'info', 'err'] as $tone) {
            $this->assertMatchesRegularExpression('/\.pill\[data-tone="'.$tone.'"\]\s*\{[^}]*color:\s*var\(--'.$tone.'-text\)/', $css, "pill $tone usa --$tone-text");
        }
        $this->assertMatchesRegularExpression('/\.field-error\s*\{[^}]*color:\s*var\(--err-text\)/', $css);
    }

    public function test_dec_100_derived_tokens_are_not_part_of_the_mockup_token_file(): void
    {
        $tokens = json_decode((string) file_get_contents(dirname(__DIR__, 3).'/docs/design/assets/tokens.json'), true, 512, JSON_THROW_ON_ERROR);
        foreach (['--ok-text', '--warn-text', '--info-text', '--err-text', '--btn-pri', '--btn-prih'] as $derived) {
            foreach (['light', 'dark_overrides', 'compact_overrides', 'mobile_overrides'] as $group) {
                $this->assertArrayNotHasKey($derived, $tokens[$group], "$derived é derivado (DEC-100), não token do mockup");
            }
        }
    }

    public function test_css_tokens_match_the_approved_mockup_tokens(): void
    {
        $tokens = json_decode((string) file_get_contents(dirname(__DIR__, 3).'/docs/design/assets/tokens.json'), true, 512, JSON_THROW_ON_ERROR);
        $css = (string) file_get_contents(dirname(__DIR__, 2).'/resources/css/app.css');
        $blocks = [
            'light' => ':root',
            'dark_overrides' => ':root[data-theme="dark"]',
            'compact_overrides' => ':root[data-density="compact"]',
            'mobile_overrides' => ':root:root',
        ];

        foreach ($blocks as $group => $selector) {
            $declared = $this->cssBlock($css, $selector);
            foreach ($tokens[$group] as $name => $value) {
                $this->assertSame($value, $declared[$name] ?? null, "$group: $name diverge de tokens.json");
            }
        }
    }
}
