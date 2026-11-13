<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Vite;
use Symfony\Component\HttpFoundation\Response;

/**
 * Cabeçalhos de segurança em todas as respostas web. (O cookie de sessão Secure, DEC-102/104, vem do framework: sempre em
 * produção; fora dela, com `session.secure` nulo o Symfony marca Secure quando a requisição é HTTPS.)
 * HSTS (DEC-104) só em resposta a requisição segura: nunca em HTTP local. Sem `preload`: entrar na lista de pré-carga
 * do navegador não se desfaz e fica para uma decisão própria.
 *
 * CSP completa (05-T9, achado M-7 do Sênior): script e estilo só com o nonce da requisição (o Vite o põe nos `<script>`/`<link>`; o Blade, no
 * script inline do tema e no `<meta property="csp-nonce">` que o Inertia e o xterm leem para os `<style>` que criam por código).
 * Nenhum `unsafe-inline` nem `unsafe-eval`. `connect-src 'self'` cobre fetch e XHR; o WebSocket do terminal (mesma origem, 05-T7) vai
 * também por `ws(s)://` explícito derivado de `APP_URL` (não do `Host` da requisição em produção), porque `'self'` não cobre `ws:` em todo
 * navegador. Em desenvolvimento (`npm run dev`) o servidor do Vite entra nas fontes necessárias, e só ali (em produção `public/hot` nem é lido).
 * Dívida: sem `report-to`/`report-uri` (violações só aparecem no console do navegador) e sem `TrustHosts` do framework (05-T9, B3).
 */
class SecurityHeaders
{
    public function handle(Request $request, Closure $next): Response
    {
        // Antes de gerar a resposta: o `@vite` e as views leem este nonce ao renderizar.
        $nonce = Vite::useCspNonce();
        $response = $next($request);
        $response->headers->set('Content-Security-Policy', self::policy($request, $nonce));
        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('Referrer-Policy', 'same-origin');
        if ($request->isSecure()) {
            $response->headers->set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
        }

        return $response;
    }

    public static function policy(Request $request, string $nonce): string
    {
        $sockets = self::socketSources($request);
        $dev = self::devServer();
        $directives = [
            'default-src' => ["'self'"],
            'script-src' => ["'self'", "'nonce-{$nonce}'", ...$dev],
            'style-src' => ["'self'", "'nonce-{$nonce}'", ...$dev],
            'img-src' => ["'self'", 'data:', ...$dev],
            'font-src' => ["'self'", ...$dev],
            'connect-src' => ["'self'", ...$sockets, ...$dev, ...array_map(fn (string $origin): string => preg_replace('#^http#', 'ws', $origin), $dev)],
            'object-src' => ["'none'"],
            'base-uri' => ["'none'"],
            'form-action' => ["'self'"],
            'frame-ancestors' => ["'none'"],
        ];

        return implode('; ', array_map(fn (string $name, array $sources): string => $name.' '.implode(' ', $sources), array_keys($directives), $directives));
    }

    /**
     * Fontes do WebSocket do terminal (05-T7: o SERVER exige `Origin` igual à URL pública da instalação). Derivadas de `APP_URL`, NUNCA do
     * cabeçalho `Host` em produção (um `Host` forjado, ou um proxy que o repasse sem conferir, não escolhe para onde a página pode
     * conectar). `APP_URL` ausente ou inválida deixa só o `'self'` do `connect-src` (o navegador casa o WebSocket da mesma origem). Fora da
     * produção o host da requisição também entra (desenvolvimento em porta diferente da do `APP_URL`).
     *
     * @return list<string>
     */
    private static function socketSources(Request $request): array
    {
        $sources = [];
        $app = parse_url(trim((string) config('app.url')));
        if (is_array($app) && in_array($app['scheme'] ?? '', ['http', 'https'], true) && isset($app['host']) && preg_match('/^[A-Za-z0-9.\-]+$|^\[[0-9A-Fa-f:.]+\]$/D', $app['host']) === 1
            && ! isset($app['user']) && ! isset($app['pass'])) {
            $sources[] = ($app['scheme'] === 'https' ? 'wss://' : 'ws://').$app['host'].(isset($app['port']) ? ':'.$app['port'] : '');
        }
        if (! app()->environment('production')) {
            $sources[] = ($request->isSecure() ? 'wss://' : 'ws://').$request->getHttpHost();
        }

        return array_values(array_unique($sources));
    }

    /**
     * Origem do servidor do Vite em desenvolvimento (arquivo `public/hot`), ou nada. Só fora da produção, quando o arquivo existe e traz uma
     * URL http(s): em produção o arquivo nem é lido (B3), e a política fica restrita à própria origem.
     *
     * @return list<string>
     */
    private static function devServer(): array
    {
        if (app()->environment('production')) {
            return [];
        }
        $file = Vite::hotFile();
        $url = is_file($file) ? trim((string) file_get_contents($file)) : '';
        $parts = parse_url($url);
        if (! is_array($parts) || ! in_array($parts['scheme'] ?? '', ['http', 'https'], true) || ! isset($parts['host'])) {
            return [];
        }

        return [$parts['scheme'].'://'.$parts['host'].(isset($parts['port']) ? ':'.$parts['port'] : '')];
    }
}
