<?php

namespace Tests\Feature;

use App\Support\PageJson;
use Illuminate\Support\Facades\Route;
use Inertia\Inertia;
use Tests\TestCase;

/**
 * Revisão do Sênior B6 (05-T9): o JSON da página sai com os escapes HEX. Um texto de equipamento com `<!--<script>` (motivo de sessão, banner,
 * hostname) levaria o analisador de HTML ao estado "script data double escaped", em que o `</script>` do bloco não fecha e o resto da página é
 * engolido. A prova olha o HTML cru e o JSON decodificado (que tem de voltar idêntico, para o Inertia no navegador).
 */
class PageJsonTest extends TestCase
{
    private const HOSTILE = "x<!--<script>alert(1)</script>-->&amp; 'a' \"b\" \u{2028} </ScRiPt>";

    private function page(): string
    {
        Route::middleware('web')->get('/_page-json-probe', fn () => Inertia::render('Auth/Login', ['status' => self::HOSTILE, 'errors' => [], 'sessionExpired' => false]));

        return $this->withoutVite()->get('/_page-json-probe')->assertOk()->getContent();
    }

    /** O bloco `data-page` como um analisador de HTML o veria: até o PRIMEIRO `</script>` depois do início. */
    private function dataBlock(string $html): string
    {
        $start = strpos($html, '<script data-page="app" type="application/json">');
        $this->assertNotFalse($start, 'o bloco da página existe');
        $start += strlen('<script data-page="app" type="application/json">');
        $end = stripos($html, '</script>', $start);
        $this->assertNotFalse($end, 'o bloco fecha');

        return substr($html, $start, $end - $start);
    }

    public function test_a_hostile_text_never_leaves_html_significant_characters_inside_the_data_script(): void
    {
        $block = $this->dataBlock($this->page());

        foreach (['<', '>', '&', "'", '<!--', '<script'] as $forbidden) {
            $this->assertStringNotContainsString($forbidden, $block, "`$forbidden` literal dentro do bloco de dados");
        }
    }

    public function test_the_page_survives_the_hostile_text_and_the_data_decodes_to_the_same_value(): void
    {
        $html = $this->page();
        $block = $this->dataBlock($html);

        $page = json_decode($block, true, 512, JSON_THROW_ON_ERROR);
        $this->assertSame(self::HOSTILE, $page['props']['status']);
        // O resto da página continua depois do bloco: o contêiner do app e o fim do documento.
        $this->assertStringContainsString('<div id="app"></div>', $html);
        $this->assertStringContainsString('</body>', $html);
        $this->assertSame(1, substr_count(strtolower($html), '<script data-page'));
    }

    public function test_the_default_encoding_would_have_had_the_hostile_text_in_the_block(): void
    {
        // Controle do teste: sem as opções HEX o mesmo texto SAI cru (por isso a diretiva existe) — o teste sabe ver o defeito.
        $plain = json_encode(['status' => self::HOSTILE]);
        $this->assertStringContainsString('<!--<script>', $plain);
        $this->assertStringNotContainsString('<!--<script>', PageJson::encode(['status' => self::HOSTILE]));
    }

    public function test_encoding_failure_is_an_error_never_an_empty_page(): void
    {
        $this->expectException(\JsonException::class);
        PageJson::encode(['status' => "\xB1\x31"]); // UTF-8 inválido
    }
}
