<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Troca obrigatória de senha (DEC-108). A sessão guarda um ESPELHO de `must_change_password` (ver ServerApi); o SERVER
 * decide a cada chamada. Com o espelho ligado, toda página vai para Configurações > Segurança, e a resposta de qualquer
 * controlador é trocada pelo mesmo redirecionamento se o espelho ligar durante a requisição (um 403
 * `password_change_required` do SERVER). As rotas abaixo são as que o SERVER mantém liberadas (senha, saída e o
 * interruptor da organização); a página de segurança relê /auth/me e desliga o espelho quando o SERVER liberou.
 */
class EnforcePasswordChange
{
    private const ALLOWED = [
        'settings.security', 'account.password.index', 'account.password.update', 'logout',
        'settings.organizations', 'organizations.password-check.update',
    ];

    public function handle(Request $request, Closure $next): Response
    {
        $session = $request->session();
        $free = in_array($request->route()?->getName(), self::ALLOWED, true);
        if (! $free && $session->get('must_change_password') === true) {
            return $this->toSecurity();
        }
        $response = $next($request);
        if (! $free && $session->get('must_change_password') === true) {
            return $this->toSecurity();
        }

        return $response;
    }

    private function toSecurity(): Response
    {
        return redirect()->route('settings.security')->with('password_change_required', true);
    }
}
