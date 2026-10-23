<?php

namespace Tests\Feature;

use App\Providers\AppServiceProvider;
use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * DEC-104: HTTPS obrigatório em produção (APP_ENV=production) x HTTP só em desenvolvimento (local/testing).
 * Cada ponto roda nos DOIS perfis; o perfil de produção recria a aplicação com a variável de ambiente trocada
 * (env -> config -> boot), não com config() trocada em cima de um app de teste.
 */
class ProductionProfileTest extends TestCase
{
    private const TOKEN = 'production-token-0123456789abcdef0123456789abcdef0123456789abcdef0';

    private const PRODUCTION = ['APP_ENV' => 'production', 'APP_URL' => 'https://tarantula.example.com'];

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
    }

    protected function tearDown(): void
    {
        TrustProxies::flushState();
        parent::tearDown();
    }

    private function sessionCookie($response)
    {
        return collect($response->headers->getCookies())->first(fn ($c) => $c->getName() === config('session.cookie'));
    }

    private function page($response): string
    {
        return html_entity_decode((string) $response->getContent());
    }

    // ---- cookie de sessão ----

    public function test_production_session_cookie_is_secure_even_over_plain_http_and_cannot_be_switched_off(): void
    {
        $this->withEnvironment(self::PRODUCTION, function (): void {
            $this->assertTrue($this->sessionCookie($this->get('http://localhost/login'))->isSecure());
            $this->assertTrue($this->sessionCookie($this->get('https://localhost/login'))->isSecure());
        });
        $this->withEnvironment(self::PRODUCTION + ['SESSION_SECURE_COOKIE' => 'false'], function (): void {
            $this->assertTrue(config('session.secure'));
            $this->assertTrue($this->sessionCookie($this->get('http://localhost/login'))->isSecure(), 'SESSION_SECURE_COOKIE=false não vale em produção');
        });
    }

    public function test_local_session_cookie_stays_automatic_so_plain_http_development_works(): void
    {
        $this->assertNull(config('session.secure'));
        $this->assertFalse($this->sessionCookie($this->get('http://localhost/login'))->isSecure());
        $this->assertTrue($this->sessionCookie($this->get('https://localhost/login'))->isSecure());
    }

    // ---- histórico do Inertia ----

    public function test_inertia_history_is_encrypted_in_production_only(): void
    {
        $this->assertFalse(config('inertia.history.encrypt'));
        $this->assertStringNotContainsString('"encryptHistory":true', $this->page($this->get('/login')));

        $this->withEnvironment(self::PRODUCTION, function (): void {
            $this->assertTrue(config('inertia.history.encrypt'));
            $this->assertStringContainsString('"encryptHistory":true', $this->page($this->get('https://localhost/login')));
        });
    }

    public static function historyClearingRequests(): array
    {
        return [
            'logout' => ['POST', '/logout', [], false],
            'sessão expirada pelo SERVER (401)' => ['GET', '/organizations', [], false],
            'senha trocada' => ['POST', '/account/password', ['current_password' => 'senha atual', 'new_password' => 'nova frase-senha bem longa', 'new_password_confirmation' => 'nova frase-senha bem longa', 'totp' => '123456'], false],
            'TOTP rotacionado' => ['POST', '/account/totp', ['current_password' => 'senha atual', 'current_totp' => '123456', 'new_secret_base32' => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', 'new_totp' => '654321'], false],
            'expiração absoluta de 8 h' => ['GET', '/organizations', [], true],
        ];
    }

    /** O logout e todo fim de sessão pedem ao cliente que descarte o histórico (cifrado em produção): uma vez, na tela de login. */
    #[DataProvider('historyClearingRequests')]
    public function test_every_way_the_session_ends_asks_the_client_to_clear_its_history(string $method, string $uri, array $payload, bool $absoluteExpiry): void
    {
        $this->withEnvironment(self::PRODUCTION, function () use ($method, $uri, $payload, $absoluteExpiry): void {
            // Logout e senha/TOTP trocados: o SERVER confirma (204). Visão 401: o SERVER recusa o token.
            Http::fake(['*' => $uri === '/organizations' ? Http::response(['code' => 'unauthorized'], 401) : Http::response([], 204)]);
            $this->withSession([
                'server_token' => self::TOKEN,
                'server_session_started_at' => $absoluteExpiry ? now()->subMinutes(481)->timestamp : now()->timestamp,
            ])->startSession();

            $response = $method === 'GET'
                ? $this->get('https://localhost'.$uri)
                : $this->call($method, 'https://localhost'.$uri, $payload + ['_token' => csrf_token()]);

            $response->assertRedirect();
            $this->assertStringContainsString('"clearHistory":true', $this->page($this->get('https://localhost/login')));
            $this->assertStringNotContainsString('"clearHistory":true', $this->page($this->get('https://localhost/login')), 'o pedido vale uma vez');
        });
    }

    public function test_absolute_expiry_discards_the_whole_session_like_any_other_expiry(): void
    {
        $this->withSession([
            'server_token' => self::TOKEN, 'server_user' => ['id' => 'u'], 'active_organization_id' => 'org-1',
            'server_session_started_at' => now()->subMinutes(481)->timestamp,
        ])->startSession();
        $csrf = csrf_token();

        $this->get('/users')->assertRedirect('/login')->assertSessionHas('sessionExpired', true)
            ->assertSessionMissing('server_token')->assertSessionMissing('active_organization_id');
        $this->assertNotSame($csrf, session()->token());
    }

    // ---- HSTS ----

    public function test_hsts_is_sent_only_on_secure_requests_without_preload(): void
    {
        $secure = $this->get('https://localhost/login');
        $secure->assertHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
        $this->assertStringNotContainsString('preload', (string) $secure->headers->get('Strict-Transport-Security'));
        $this->get('https://localhost/nao-existe')->assertNotFound()->assertHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');

        $this->get('http://localhost/login')->assertHeaderMissing('Strict-Transport-Security');
        $this->get('http://localhost/nao-existe')->assertNotFound()->assertHeaderMissing('Strict-Transport-Security');
    }

    public function test_hsts_follows_the_scheme_seen_through_a_trusted_tls_proxy(): void
    {
        $this->withEnvironment(self::PRODUCTION + ['TRUSTED_PROXIES' => '127.0.0.1'], function (): void {
            $this->get('http://localhost/login')->assertHeaderMissing('Strict-Transport-Security');
            $this->withHeaders(['X-Forwarded-Proto' => 'https'])->get('http://localhost/login')
                ->assertHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
        });
        // Sem TRUSTED_PROXIES o cabeçalho do cliente não promove a requisição a HTTPS.
        $this->withHeaders(['X-Forwarded-Proto' => 'https'])->get('http://localhost/login')->assertHeaderMissing('Strict-Transport-Security');
    }

    // ---- APP_URL em produção ----

    public static function appUrls(): array
    {
        return [
            'produção com https' => ['production', 'https://tarantula.example.com', false],
            'produção com HTTPS em maiúsculas' => ['production', 'HTTPS://tarantula.example.com', false],
            'produção com http' => ['production', 'http://tarantula.example.com', true],
            'produção sem URL' => ['production', null, true],
            'produção com localhost em http' => ['production', 'http://localhost', true],
            'local com http' => ['local', 'http://localhost', false],
            'testes com http' => ['testing', 'http://localhost', false],
        ];
    }

    #[DataProvider('appUrls')]
    public function test_production_url_problem(string $environment, ?string $url, bool $problem): void
    {
        $message = AppServiceProvider::productionUrlProblem($environment, $url);

        $this->assertSame($problem, $message !== null);
        if ($problem) {
            $this->assertStringContainsString('APP_URL', (string) $message);
            $this->assertStringContainsString('https://', (string) $message);
        }
    }

    public function test_healthcheck_fails_in_production_without_an_https_app_url_and_passes_otherwise(): void
    {
        $this->withEnvironment(['APP_ENV' => 'production', 'APP_URL' => 'http://tarantula.example.com'], function (): void {
            $this->get('/up')->assertStatus(500);
        });
        $this->withEnvironment(self::PRODUCTION, function (): void {
            $this->get('/up')->assertOk();
        });
        // Desenvolvimento e testes com APP_URL http continuam saudáveis.
        $this->get('/up')->assertOk();
    }

    // ---- B5: TRUSTED_PROXIES e cabeçalhos X-Forwarded-* ----

    public static function headerLists(): array
    {
        $for = Request::HEADER_X_FORWARDED_FOR;
        $port = Request::HEADER_X_FORWARDED_PORT;
        $proto = Request::HEADER_X_FORWARDED_PROTO;
        $default = $for | $port | $proto;

        return [
            'vazio = FOR, PORT e PROTO' => [null, $default],
            'texto vazio' => ['  ', $default],
            'só nomes desconhecidos' => ['AWS_ELB,FORWARDED,x', $default],
            'lista explícita' => ['for, proto', $for | $proto],
            'host só se escrito' => ['FOR,PORT,PROTO,HOST', $default | Request::HEADER_X_FORWARDED_HOST],
            'prefix só se escrito' => ['PREFIX', Request::HEADER_X_FORWARDED_PREFIX],
        ];
    }

    #[DataProvider('headerLists')]
    public function test_trusted_proxy_headers_env_is_parsed(?string $env, int $expected): void
    {
        $this->assertSame($expected, AppServiceProvider::trustedProxyHeaders($env));
    }

    public function test_a_trusted_proxy_cannot_set_the_host_or_prefix_unless_configured(): void
    {
        $headers = ['X-Forwarded-Host' => 'evil.example', 'X-Forwarded-Prefix' => '/evil', 'X-Forwarded-Proto' => 'https'];

        $this->withEnvironment(['TRUSTED_PROXIES' => '127.0.0.1'], function () use ($headers): void {
            // Proto é confiável (o proxy termina o TLS); Host e Prefix não: o redirecionamento continua em localhost.
            $this->withHeaders($headers)->get('http://localhost/')->assertRedirect('https://localhost/login');
        });
        $this->withEnvironment(['TRUSTED_PROXIES' => '127.0.0.1', 'TRUSTED_PROXY_HEADERS' => 'FOR,PORT,PROTO,HOST'], function () use ($headers): void {
            $this->withHeaders($headers)->get('http://localhost/')->assertRedirect('https://evil.example/login');
        });
    }
}
