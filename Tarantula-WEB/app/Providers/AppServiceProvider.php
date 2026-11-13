<?php

namespace App\Providers;

use App\Services\ServerApi;
use App\Support\PageJson;
use Illuminate\Cache\RateLimiting\Limit;
use Illuminate\Foundation\Events\DiagnosingHealth;
use Illuminate\Http\Middleware\TrustProxies;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Blade;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\RateLimiter;
use Illuminate\Support\ServiceProvider;
use Inertia\Inertia;

class AppServiceProvider extends ServiceProvider
{
    private const LOGIN_THROTTLED = 'Muitas tentativas de entrada. Aguarde um minuto e tente novamente.';

    public function register(): void
    {
        // Uma instância por requisição: guarda a memoização de ServerApi::getOnce().
        $this->app->scoped(ServerApi::class);
    }

    public function boot(): void
    {
        $proxies = self::trustedProxies(config('services.tarantula.trusted_proxies'));
        if ($proxies !== null) {
            TrustProxies::at($proxies);
        }
        TrustProxies::withHeaders(self::trustedProxyHeaders(config('services.tarantula.trusted_proxy_headers')));
        $this->requireHttpsInProduction();
        $this->loginRateLimiter();
        $this->searchRateLimiter();
        Blade::directive('pageData', fn (): string => PageJson::markup());
    }

    /**
     * DEC-104: produção exige HTTPS. Com APP_URL que não seja https://, a instalação não passa no healthcheck (/up devolve
     * 500 e registra o motivo), o que a mantém fora de serviço atrás de orquestrador/balanceador, sem quebrar o boot do
     * framework nem os comandos artisan. Desenvolvimento e testes (APP_ENV diferente de production) não são afetados.
     */
    private function requireHttpsInProduction(): void
    {
        $problem = self::productionUrlProblem($this->app->environment(), config('app.url'));
        if ($problem === null) {
            return;
        }
        Event::listen(DiagnosingHealth::class, function () use ($problem): void {
            Log::critical($problem);

            throw new \RuntimeException($problem);
        });
    }

    public static function productionUrlProblem(string $environment, mixed $appUrl): ?string
    {
        if ($environment !== 'production' || (is_string($appUrl) && stripos(trim($appUrl), 'https://') === 0)) {
            return null;
        }

        return 'APP_ENV=production exige APP_URL com https:// (DEC-104): HTTP é só para desenvolvimento. Corrija o APP_URL e o proxy TLS (TRUSTED_PROXIES).';
    }

    /**
     * TRUSTED_PROXY_HEADERS: quais cabeçalhos X-Forwarded-* os proxies confiáveis podem definir (FOR, HOST, PORT, PROTO, PREFIX,
     * separados por vírgula). Padrão: FOR, PORT e PROTO. X-Forwarded-Host e -Prefix mudariam o host e o caminho das URLs
     * geradas (redirecionamentos, links), então só valem se forem escritos.
     */
    public static function trustedProxyHeaders(mixed $value): int
    {
        $known = ['FOR' => Request::HEADER_X_FORWARDED_FOR, 'HOST' => Request::HEADER_X_FORWARDED_HOST, 'PORT' => Request::HEADER_X_FORWARDED_PORT,
            'PROTO' => Request::HEADER_X_FORWARDED_PROTO, 'PREFIX' => Request::HEADER_X_FORWARDED_PREFIX];
        $headers = 0;
        if (is_string($value)) {
            foreach (explode(',', $value) as $name) {
                $headers |= $known[strtoupper(trim($name))] ?? 0;
            }
        }

        return $headers !== 0 ? $headers : Request::HEADER_X_FORWARDED_FOR | Request::HEADER_X_FORWARDED_PORT | Request::HEADER_X_FORWARDED_PROTO;
    }

    /**
     * TRUSTED_PROXIES: lista separada por vírgula de IPs/CIDR dos proxies que terminam TLS; `*` só se escrito
     * explicitamente. Vazio = nenhum proxy confiável (X-Forwarded-* ignorado), o comportamento padrão.
     * Lido em boot() (config), não em bootstrap/app.php, porque lá o .env ainda não foi carregado.
     *
     * @return array<int,string>|string|null
     */
    public static function trustedProxies(mixed $value): array|string|null
    {
        if (! is_string($value) || trim($value) === '') {
            return null;
        }
        if (trim($value) === '*') {
            return '*';
        }

        return array_values(array_filter(array_map('trim', explode(',', $value)), fn (string $proxy): bool => $proxy !== ''));
    }

    /**
     * GET /search (07-T15): a busca é uma varredura no SERVER (sem índice); 30/min por sessão, além do debounce de 300 ms do campo.
     * A chave é a sessão, não o IP: atrás de proxy sem TRUSTED_PROXIES o IP seria um só para todos. Passou do limite: 429, que o
     * campo mostra como "ocupado". Definido aqui (e não em routes/web.php) para valer também com `route:cache`.
     */
    private function searchRateLimiter(): void
    {
        RateLimiter::for('search', fn (Request $request): Limit => Limit::perMinute(30)->by(hash('sha256', (string) $request->session()->get('server_token'))));
    }

    /**
     * POST /login (DEC-101): 5/min por IP+usuário e 20/min por IP (padrões provisórios, por ambiente).
     * A chave usa o que foi digitado, existindo a conta ou não, e a mensagem é a mesma: nada revela se o usuário existe.
     * O bloqueio por conta no SERVER (DEC-055–057) continua sendo a autoridade.
     * O IP vem de Request::ip(): atrás de proxy sem TRUSTED_PROXIES é o do proxy, e o limite por IP vira global.
     */
    private function loginRateLimiter(): void
    {
        RateLimiter::for('login', function (Request $request): array {
            $respond = function (Request $request, array $headers) {
                $errors = ['credentials' => self::LOGIN_THROTTLED];
                // Navegação do Inertia: o próprio formulário mostra o erro, ainda com status 429.
                if ($request->header('X-Inertia')) {
                    return Inertia::render('Auth/Login', ['errors' => $errors, 'sessionExpired' => false, 'status' => null])
                        ->toResponse($request)->setStatusCode(429)->withHeaders($headers);
                }

                return response()->view('errors.429', [], 429)->withHeaders($headers);
            };
            // Valor que não é texto (ex.: username[]=x) cai na validação (422/erro de campo), não em erro 500 aqui.
            $input = $request->input('username');
            $username = mb_strtolower(trim(is_string($input) ? $input : ''));

            return [
                Limit::perMinute((int) config('services.tarantula.login_per_user_per_minute'))
                    ->by($request->ip().'|'.$username)->response($respond),
                Limit::perMinute((int) config('services.tarantula.login_per_ip_per_minute'))
                    ->by($request->ip())->response($respond),
            ];
        });
    }
}
