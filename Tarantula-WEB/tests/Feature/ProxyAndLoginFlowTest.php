<?php

namespace Tests\Feature;

use App\Providers\AppServiceProvider;
use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/** Proxies confiáveis (M3), login/logout sem herdar sessão alheia e histórico do Inertia (M4), username inválido. */
class ProxyAndLoginFlowTest extends TestCase
{
    private const TOKEN = 'flow-token-0123456789abcdef0123456789abcdef0123456789abcdef0123456789';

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

    private function attempt(string $username, array $headers = [])
    {
        return $this->withHeaders($headers)->post('/login', ['_token' => csrf_token(), 'username' => $username, 'password' => 'errada', 'totp' => '000000']);
    }

    private function sessionCookie($response)
    {
        return collect($response->headers->getCookies())->first(fn ($c) => $c->getName() === config('session.cookie'));
    }

    // ---- M3: TRUSTED_PROXIES ----

    public static function proxyLists(): array
    {
        return [
            'vazio = nenhum' => [null, null],
            'texto vazio' => ['  ', null],
            'um IP' => ['10.0.0.1', ['10.0.0.1']],
            'lista com espaços' => [' 10.0.0.1 , 10.0.0.0/8,, ', ['10.0.0.1', '10.0.0.0/8']],
            'curinga só se escrito' => ['*', '*'],
        ];
    }

    #[DataProvider('proxyLists')]
    public function test_trusted_proxies_env_is_parsed(?string $env, array|string|null $expected): void
    {
        $this->assertSame($expected, AppServiceProvider::trustedProxies($env));
    }

    public function test_no_proxy_is_trusted_by_default(): void
    {
        $this->assertNull(config('services.tarantula.trusted_proxies'));
    }

    public function test_behind_a_trusted_tls_proxy_the_cookie_is_secure_and_the_throttle_counts_the_real_ip(): void
    {
        Cache::flush();
        TrustProxies::at('127.0.0.1');
        config(['services.tarantula.login_per_user_per_minute' => 100, 'services.tarantula.login_per_ip_per_minute' => 2]);
        Http::fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->assertTrue($this->sessionCookie($this->withHeaders(['X-Forwarded-Proto' => 'https'])->get('http://localhost/login'))->isSecure());

        $this->startSession();
        // Clientes diferentes atrás do mesmo proxy não dividem o limite por IP...
        foreach (['203.0.113.1', '203.0.113.2', '203.0.113.3', '203.0.113.4'] as $n => $ip) {
            $this->attempt("usuario-$n", ['X-Forwarded-For' => $ip])->assertRedirect();
        }
        // ...e o mesmo cliente real é limitado.
        $this->attempt('usuario-x', ['X-Forwarded-For' => '203.0.113.9'])->assertRedirect();
        $this->attempt('usuario-y', ['X-Forwarded-For' => '203.0.113.9'])->assertRedirect();
        $this->attempt('usuario-z', ['X-Forwarded-For' => '203.0.113.9'])->assertStatus(429);
    }

    /** O caminho inteiro: variável de ambiente -> config -> boot() -> middleware (nada de TrustProxies::at() no teste). */
    public function test_the_env_variable_reaches_the_framework(): void
    {
        putenv('TRUSTED_PROXIES=127.0.0.1');
        $_ENV['TRUSTED_PROXIES'] = '127.0.0.1';
        try {
            $this->refreshApplication();
            $this->withoutVite();
            $this->assertSame('127.0.0.1', config('services.tarantula.trusted_proxies'));

            $this->assertTrue($this->sessionCookie($this->withHeaders(['X-Forwarded-Proto' => 'https'])->get('http://localhost/login'))->isSecure());
        } finally {
            putenv('TRUSTED_PROXIES');
            unset($_ENV['TRUSTED_PROXIES']);
        }
    }

    public function test_without_trusted_proxies_forwarded_headers_are_ignored(): void
    {
        Cache::flush();
        config(['services.tarantula.login_per_user_per_minute' => 100, 'services.tarantula.login_per_ip_per_minute' => 2]);
        Http::fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->assertFalse($this->sessionCookie($this->withHeaders(['X-Forwarded-Proto' => 'https'])->get('http://localhost/login'))->isSecure(), 'X-Forwarded-Proto não vale sem TRUSTED_PROXIES');

        $this->startSession();
        $this->attempt('usuario-a', ['X-Forwarded-For' => '203.0.113.1'])->assertRedirect();
        $this->attempt('usuario-b', ['X-Forwarded-For' => '203.0.113.2'])->assertRedirect();
        // IPs "diferentes" no cabeçalho, mesmo IP real: o limite por IP vira global (comportamento atrás de proxy sem TRUSTED_PROXIES).
        $this->attempt('usuario-c', ['X-Forwarded-For' => '203.0.113.3'])->assertStatus(429);
    }

    // ---- login ----

    public function test_login_with_an_array_username_is_a_validation_error_not_a_500(): void
    {
        Http::fake();

        $this->postJson('/login', ['username' => ['x'], 'password' => 'p', 'totp' => '123456'])
            ->assertStatus(422)->assertJsonValidationErrors('username');
        Http::assertNothingSent();
    }

    public function test_login_discards_everything_the_previous_session_held_and_keeps_only_the_intended_url(): void
    {
        Http::fake(['*' => Http::response(['token' => self::TOKEN])]);

        $this->withSession([
            'server_token' => 'token-do-outro-usuario', 'server_user' => ['id' => 'outro'], 'active_organization_id' => 'org-do-outro',
            'url.intended' => 'http://localhost/users', 'resto' => 'x',
        ])->startSession();

        $this->post('/login', ['_token' => csrf_token(), 'username' => 'u', 'password' => 'p', 'totp' => '123456'])
            ->assertRedirect('http://localhost/users')
            ->assertSessionHas('server_token', self::TOKEN)
            ->assertSessionMissing('server_user')
            ->assertSessionMissing('active_organization_id')
            ->assertSessionMissing('resto');
    }

    public function test_session_expired_by_a_401_can_log_in_again_and_work(): void
    {
        $second = 'segundo-token-'.str_repeat('b', 50);
        Http::fake([
            '*auth/me' => Http::sequence()->push(['code' => 'unauthorized'], 401),
            '*auth/login' => Http::response(['token' => $second]),
            '*' => Http::response(['data' => [], 'next_cursor' => null]),
        ]);
        $this->withSession(['server_token' => self::TOKEN, 'server_user' => ['id' => 'u1'], 'active_organization_id' => 'org-1', 'server_session_started_at' => now()->timestamp])
            ->startSession();

        $this->get('/users')->assertRedirect('/login')->assertSessionMissing('server_token');
        $this->assertStringContainsString('sessionExpired', html_entity_decode((string) $this->get('/login')->getContent()));

        $this->post('/login', ['_token' => csrf_token(), 'username' => 'u', 'password' => 'p', 'totp' => '123456'])
            ->assertRedirect()->assertSessionHas('server_token', $second)->assertSessionMissing('server_user');
        $this->get('/organizations')->assertOk();
        $this->assertSame($second, session('server_token'));
    }

    // ---- M4: histórico do Inertia ----

    public function test_logout_and_expiry_ask_the_client_to_clear_its_history_cache_once(): void
    {
        // 1ª chamada: o logout no SERVER (204); as seguintes: 401.
        Http::fake(['*' => Http::sequence()->push([], 204)->whenEmpty(Http::response(['code' => 'unauthorized'], 401))]);

        $this->withSession(['server_token' => self::TOKEN])->post('/logout')->assertRedirect('/login');
        $this->assertStringContainsString('"clearHistory":true', html_entity_decode((string) $this->get('/login')->getContent()));
        $this->assertStringNotContainsString('"clearHistory":true', html_entity_decode((string) $this->get('/login')->getContent()), 'o pedido vale uma vez');

        $this->withSession(['server_token' => self::TOKEN])->get('/organizations')->assertRedirect('/login');
        $this->assertStringContainsString('"clearHistory":true', html_entity_decode((string) $this->get('/login')->getContent()));
    }
}
