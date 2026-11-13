<?php

namespace Tests\Feature;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/** Cabeçalhos (M1), sessão (M2/DEC-102) e limite de login (M3/DEC-101). */
class SessionHardeningTest extends TestCase
{
    private const TOKEN = 'hardening-token-0123456789abcdef0123456789abcdef0123456789abcdef012';

    protected function setUp(): void
    {
        parent::setUp();
        $this->withoutVite();
    }

    // ---- M1: cabeçalhos de segurança em toda resposta web ----

    #[DataProvider('responses')]
    public function test_every_web_response_carries_the_security_headers(string $method, string $uri, int $status): void
    {
        Http::fake(['*' => Http::response([], 503)]);

        $response = $this->call($method, $uri);

        $response->assertStatus($status);
        // CSP completa (05-T9, M-7): o detalhe de cada diretiva está em ContentSecurityPolicyTest; aqui basta que ela esteja em toda resposta.
        $this->assertStringContainsString("frame-ancestors 'none'", (string) $response->headers->get('Content-Security-Policy'));
        $this->assertStringContainsString("default-src 'self'", (string) $response->headers->get('Content-Security-Policy'));
        $response->assertHeader('X-Frame-Options', 'DENY');
        $response->assertHeader('X-Content-Type-Options', 'nosniff');
        $response->assertHeader('Referrer-Policy', 'same-origin');
    }

    public static function responses(): array
    {
        return [
            'login' => ['GET', '/login', 200],
            'redirect para o login' => ['GET', '/', 302],
            'rota inexistente (404)' => ['GET', '/nao-existe', 404],
        ];
    }

    // ---- M2: cookie, cifra e tempo de vida ----

    public function test_session_defaults_follow_dec_102(): void
    {
        $this->assertTrue(config('session.encrypt'));
        $this->assertSame(15, config('session.lifetime'));
        $this->assertSame(480, config('session.absolute_lifetime'));
        $this->assertTrue(config('session.http_only'));
        $this->assertSame('lax', config('session.same_site'));
    }

    public function test_session_cookie_is_secure_over_https_and_works_over_plain_http(): void
    {
        $https = $this->get('https://localhost/login');
        $cookie = collect($https->headers->getCookies())->first(fn ($c) => $c->getName() === config('session.cookie'));
        $this->assertTrue($cookie->isSecure());
        $this->assertTrue($cookie->isHttpOnly());
        $this->assertSame('lax', $cookie->getSameSite());
    }

    public function test_session_cookie_is_not_secure_over_plain_http(): void
    {
        $http = $this->get('http://localhost/login');
        $cookie = collect($http->headers->getCookies())->first(fn ($c) => $c->getName() === config('session.cookie'));
        $this->assertFalse($cookie->isSecure());
    }

    public function test_login_regenerates_the_session_and_stamps_its_start(): void
    {
        Http::fake(['*' => Http::response(['token' => self::TOKEN])]);
        $this->startSession();
        $before = session()->getId();

        $this->post('/login', ['_token' => csrf_token(), 'username' => 'u', 'password' => 'p', 'totp' => '123456']);

        $this->assertNotSame($before, session()->getId());
        $this->assertSame(now()->timestamp, session('server_session_started_at'));
    }

    public function test_session_past_the_absolute_lifetime_is_dropped_even_while_active(): void
    {
        Http::fake(['*' => Http::response(['data' => [], 'next_cursor' => null])]);
        $started = now()->subMinutes(481)->timestamp;

        $this->withSession(['server_token' => self::TOKEN, 'server_user' => ['id' => 'u'], 'server_session_started_at' => $started])
            ->get('/users')
            ->assertRedirect('/login')
            ->assertSessionHas('sessionExpired', true)
            ->assertSessionMissing('server_token')
            ->assertSessionMissing('server_user');
    }

    public function test_session_inside_the_absolute_lifetime_keeps_working(): void
    {
        Http::fake(['*' => Http::response(['data' => [], 'next_cursor' => null])]);

        $this->withSession(['server_token' => self::TOKEN, 'server_session_started_at' => now()->subMinutes(479)->timestamp])
            ->get('/organizations')
            ->assertOk();
    }

    public function test_a_session_created_before_the_stamp_starts_counting_now(): void
    {
        Http::fake(['*' => Http::response(['data' => [], 'next_cursor' => null])]);

        $this->withSession(['server_token' => self::TOKEN])->get('/organizations')->assertOk();

        $this->assertSame(now()->timestamp, session('server_session_started_at'));
    }

    /** O 401 do SERVER encerra a sessão da WEB por inteiro, não só o token. */
    #[DataProvider('unauthorizedRequests')]
    public function test_server_401_invalidates_the_whole_web_session(string $method, string $uri, array $payload): void
    {
        Http::fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);

        $this->withSession([
            'server_token' => self::TOKEN, 'server_user' => ['id' => 'u1'], 'active_organization_id' => 'org-1', 'leftover' => 'x',
        ])->startSession();
        $csrf = csrf_token();

        // GET com X-Inertia exigiria a versão dos assets; mutações é que passam pelo Inertia.
        $response = $method === 'GET'
            ? $this->get($uri)
            : $this->json($method, $uri, $payload, ['X-Inertia' => 'true', 'Accept' => 'text/html, application/xhtml+xml']);

        $response->assertRedirect('/login')->assertSessionHas('sessionExpired', true);
        foreach (['server_token', 'server_user', 'active_organization_id', 'leftover'] as $key) {
            $response->assertSessionMissing($key);
        }
        $this->assertNotSame($csrf, session()->token());
    }

    public static function unauthorizedRequests(): array
    {
        return [
            'visão geral' => ['GET', '/', []],
            'usuários' => ['GET', '/users', []],
            'organizações' => ['GET', '/organizations', []],
            'ativos' => ['GET', '/organizations/org-1/assets', []],
            'criar organização' => ['POST', '/organizations', ['name' => 'x', 'idempotency_key' => 'k-idem-001']],
            'criar ativo' => ['POST', '/organizations/org-1/assets', ['hostname' => 'h', 'status' => 'planned', 'tags' => [], 'custom_fields' => (object) [], 'idempotency_key' => 'k-idem-001']],
            'geral' => ['PATCH', '/settings/general', ['instance_name' => 'x', 'revision' => 1, 'idempotency_key' => 'k-idem-001']],
        ];
    }

    // ---- M3: limite de tentativas em POST /login ----

    private function attempt(string $username, array $headers = [])
    {
        return $this->withHeaders($headers)->post('/login', ['_token' => csrf_token(), 'username' => $username, 'password' => 'errada', 'totp' => '000000']);
    }

    public function test_login_is_limited_per_ip_and_user_with_a_portuguese_429_that_does_not_reveal_the_account(): void
    {
        Cache::flush();
        config(['services.tarantula.login_per_user_per_minute' => 3, 'services.tarantula.login_per_ip_per_minute' => 100]);
        Http::fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);
        $this->startSession();

        foreach (range(1, 3) as $_) {
            $this->attempt('qa-admin')->assertRedirect()->assertSessionHasErrors('credentials');
        }
        $blocked = $this->attempt('qa-admin');
        $blocked->assertStatus(429);
        $this->assertStringContainsString('Muitas tentativas', $blocked->getContent());

        // O mesmo usuário com caixa diferente é a mesma chave; outro usuário (existente ou não) não é afetado.
        $this->attempt('QA-Admin ')->assertStatus(429);
        $this->attempt('outro-usuario')->assertRedirect()->assertSessionHasErrors('credentials');
        Http::assertSentCount(4);
    }

    public function test_login_429_is_the_same_for_an_unknown_and_a_known_user(): void
    {
        Cache::flush();
        config(['services.tarantula.login_per_user_per_minute' => 1, 'services.tarantula.login_per_ip_per_minute' => 100]);
        Http::fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);
        $this->startSession();

        $this->attempt('existe');
        $this->attempt('nao-existe');
        $known = $this->attempt('existe');
        $unknown = $this->attempt('nao-existe');

        $this->assertSame($known->getStatusCode(), $unknown->getStatusCode());
        // O nonce da CSP muda a cada resposta (por desenho): não é diferença entre usuário conhecido e desconhecido.
        $withoutNonce = fn (string $html): string => (string) preg_replace('/nonce="[^"]*"/', 'nonce=""', $html);
        $this->assertSame($withoutNonce((string) $known->getContent()), $withoutNonce((string) $unknown->getContent()));
    }

    public function test_login_is_limited_per_ip_across_users(): void
    {
        Cache::flush();
        config(['services.tarantula.login_per_user_per_minute' => 100, 'services.tarantula.login_per_ip_per_minute' => 4]);
        Http::fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);
        $this->startSession();

        foreach (range(1, 4) as $n) {
            $this->attempt("usuario-$n")->assertRedirect();
        }
        $this->attempt('usuario-5')->assertStatus(429);
    }

    public function test_inertia_login_gets_a_429_the_form_can_display(): void
    {
        Cache::flush();
        config(['services.tarantula.login_per_user_per_minute' => 1, 'services.tarantula.login_per_ip_per_minute' => 100]);
        Http::fake(['*' => Http::response(['code' => 'unauthorized'], 401)]);
        $this->startSession();
        $this->attempt('qa-admin', ['X-Inertia' => 'true']);

        $this->attempt('qa-admin', ['X-Inertia' => 'true'])
            ->assertStatus(429)
            ->assertHeader('X-Inertia', 'true')
            ->assertJsonPath('component', 'Auth/Login')
            ->assertJsonPath('props.errors.credentials', 'Muitas tentativas de entrada. Aguarde um minuto e tente novamente.');
    }

    public function test_login_limit_defaults_are_5_per_user_and_20_per_ip(): void
    {
        $this->assertSame(5, config('services.tarantula.login_per_user_per_minute'));
        $this->assertSame(20, config('services.tarantula.login_per_ip_per_minute'));
    }

    // ---- páginas de erro em pt-BR ----

    #[DataProvider('errorPages')]
    public function test_error_pages_exist_in_portuguese(int $status, string $title): void
    {
        $view = view('errors.'.$status)->render();

        $this->assertStringContainsString($title, $view);
        $this->assertStringContainsString('href="/"', $view);
        $this->assertStringNotContainsString('/organizations"', $view);
    }

    public static function errorPages(): array
    {
        return [[403, 'Sem permissão'], [404, 'Não encontrado'], [419, 'Sessão expirada'], [429, 'Muitas tentativas'], [500, 'Erro inesperado'], [503, 'Serviço indisponível']];
    }
}
