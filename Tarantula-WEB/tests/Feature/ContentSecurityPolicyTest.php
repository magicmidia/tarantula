<?php

namespace Tests\Feature;

use App\Http\Middleware\SecurityHeaders;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Vite;
use Tests\TestCase;

/**
 * CSP completa da WEB (05-T9, achado M-7 do Sênior). Prova a política (cada diretiva e a ausência de `unsafe-*`), que o nonce do cabeçalho é o
 * mesmo que está nos `<script>` inline e no `<meta property="csp-nonce">` (de onde o Inertia e o xterm o leem), que muda a cada resposta e que
 * o servidor de desenvolvimento do Vite só entra na política quando o arquivo `hot` existe. A prova no navegador (console sem violações) é à parte.
 */
class ContentSecurityPolicyTest extends TestCase
{
    private function csp(string $uri = '/login'): array
    {
        Http::fake(['*' => Http::response([], 503)]);
        $response = $this->withoutVite()->call('GET', $uri);
        $header = (string) $response->headers->get('Content-Security-Policy');
        $directives = [];
        foreach (explode('; ', $header) as $part) {
            [$name, $value] = array_pad(explode(' ', $part, 2), 2, '');
            $directives[$name] = $value;
        }

        return [$response, $directives, $header];
    }

    public function test_the_policy_has_every_directive_the_contract_lists(): void
    {
        [, $d] = $this->csp();

        $this->assertSame("'self'", $d['default-src']);
        $this->assertMatchesRegularExpression("/^'self' 'nonce-[A-Za-z0-9]{40}'$/", $d['script-src']);
        $this->assertMatchesRegularExpression("/^'self' 'nonce-[A-Za-z0-9]{40}'$/", $d['style-src']);
        $this->assertSame("'self' data:", $d['img-src']);
        $this->assertSame("'self'", $d['font-src']);
        $this->assertStringStartsWith("'self' ws://", $d['connect-src']);
        $this->assertSame("'none'", $d['object-src']);
        $this->assertSame("'none'", $d['base-uri']);
        $this->assertSame("'self'", $d['form-action']);
        $this->assertSame("'none'", $d['frame-ancestors']);
    }

    public function test_no_unsafe_source_and_no_wildcard_anywhere(): void
    {
        [, , $header] = $this->csp();

        $this->assertStringNotContainsString('unsafe-inline', $header);
        $this->assertStringNotContainsString('unsafe-eval', $header);
        $this->assertStringNotContainsString('*', $header);
        $this->assertStringNotContainsString('http:', $header);
    }

    public function test_the_nonce_of_the_header_is_the_one_in_the_page_and_changes_every_response(): void
    {
        [$first, $d] = $this->csp();
        preg_match("/'nonce-([A-Za-z0-9]+)'/", $d['script-src'], $header);
        $html = (string) $first->getContent();

        $this->assertSame(1, preg_match('/<script nonce="([A-Za-z0-9]+)">/', $html, $inline), 'script inline do tema sem nonce');
        $this->assertSame($header[1], $inline[1]);
        $this->assertSame(1, preg_match('/<meta property="csp-nonce" nonce="([A-Za-z0-9]+)">/', $html, $meta), 'sem o meta que o Inertia e o xterm leem');
        $this->assertSame($header[1], $meta[1]);
        $this->assertStringNotContainsString('content="'.$header[1], $html, 'o nonce não vai em atributo legível por seletor CSS');

        [, $second] = $this->csp();
        preg_match("/'nonce-([A-Za-z0-9]+)'/", $second['script-src'], $other);
        $this->assertNotSame($header[1], $other[1], 'o nonce não pode se repetir entre respostas');
    }

    public function test_the_page_has_no_other_executable_inline_script_than_the_one_with_nonce(): void
    {
        [$response] = $this->csp();
        $html = (string) $response->getContent();

        preg_match_all('/<script\b([^>]*)>/i', $html, $scripts);
        foreach ($scripts[1] as $attributes) {
            $this->assertTrue(str_contains($attributes, 'nonce="') || str_contains($attributes, 'type="application/json"') || str_contains($attributes, ' src='), "script sem nonce: <script$attributes>");
        }
        $this->assertDoesNotMatchRegularExpression('/\son[a-z]+=/i', $html, 'manipulador de evento inline');
        $this->assertDoesNotMatchRegularExpression('/<style\b/i', $html);
    }

    public function test_error_pages_carry_the_policy_and_their_inline_script_has_the_nonce(): void
    {
        [$response, $d] = $this->csp('/nao-existe');

        $response->assertStatus(404);
        preg_match("/'nonce-([A-Za-z0-9]+)'/", $d['script-src'], $header);
        $this->assertStringContainsString('<script nonce="'.$header[1].'">', (string) $response->getContent());
    }

    public function test_the_websocket_origin_comes_from_the_app_url_never_from_the_host_header_in_production(): void
    {
        $this->app['env'] = 'production';
        config(['app.url' => 'https://tarantula.example:8443']);

        foreach (['https://tarantula.example:8443/login', 'https://evil.example/login', 'http://other.example:9999/login'] as $uri) {
            [, $d] = $this->csp($uri);
            $this->assertSame("'self' wss://tarantula.example:8443", $d['connect-src'], "Host/origem da requisição não escolhe o WebSocket: $uri");
        }
        config(['app.url' => 'http://tarantula.example']);
        [, $http] = $this->csp('https://evil.example/login');
        $this->assertSame("'self' ws://tarantula.example", $http['connect-src'], 'o esquema também é o do APP_URL');
    }

    public function test_an_invalid_app_url_leaves_only_self_in_production_and_the_forged_host_is_ignored(): void
    {
        $this->app['env'] = 'production';
        foreach (['', 'tarantula.example', 'javascript:alert(1)', 'https://user:pw@tarantula.example', 'https://tarantula.example; script-src *', 'ftp://tarantula.example'] as $bad) {
            config(['app.url' => $bad]);
            [, $d, $header] = $this->csp('https://evil.example/login');
            $this->assertSame("'self'", $d['connect-src'], "APP_URL inválida: [$bad]");
            $this->assertStringNotContainsString('evil.example', $header);
        }
    }

    public function test_outside_production_the_request_host_is_also_listed_for_development(): void
    {
        config(['app.url' => 'http://localhost']);
        [, $dev] = $this->csp('http://localhost:8000/login');

        $this->assertSame("'self' ws://localhost ws://localhost:8000", $dev['connect-src']);
        [, $same] = $this->csp('http://localhost/login');
        $this->assertSame("'self' ws://localhost", $same['connect-src'], 'sem duplicar');
    }

    public function test_the_vite_dev_server_enters_only_when_the_hot_file_exists(): void
    {
        $request = Request::create('http://localhost:8000/login');
        $hot = tempnam(sys_get_temp_dir(), 'hot');
        try {
            Vite::useHotFile($hot);
            file_put_contents($hot, 'http://[::1]:5173');
            $dev = SecurityHeaders::policy($request, 'N');
            $this->assertStringContainsString("script-src 'self' 'nonce-N' http://[::1]:5173", $dev);
            $this->assertStringContainsString('ws://[::1]:5173', $dev);

            file_put_contents($hot, 'javascript:alert(1)');
            $this->assertStringNotContainsString('javascript', SecurityHeaders::policy($request, 'N'), 'URL que não é http(s) é ignorada');

            // Em produção o arquivo nem é lido (B3): um `public/hot` esquecido no servidor não abre a política.
            file_put_contents($hot, 'http://[::1]:5173');
            $this->app['env'] = 'production';
            $this->assertStringNotContainsString('5173', SecurityHeaders::policy($request, 'N'), 'produção ignora public/hot');
            $this->app['env'] = 'testing';

            unlink($hot);
            $prod = SecurityHeaders::policy($request, 'N');
            $this->assertStringNotContainsString('5173', $prod);
            $this->assertStringContainsString("connect-src 'self' ws://localhost ws://localhost:8000; object-src", $prod);
        } finally {
            @unlink($hot);
        }
    }
}
