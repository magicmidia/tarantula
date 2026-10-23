<?php

namespace App\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Cabeçalhos de segurança em todas as respostas web. (O cookie de sessão Secure, DEC-102/104, vem do framework: sempre em
 * produção; fora dela, com `session.secure` nulo o Symfony marca Secure quando a requisição é HTTPS.)
 * HSTS (DEC-104) só em resposta a requisição segura: nunca em HTTP local. Sem `preload`: entrar na lista de pré-carga
 * do navegador não se desfaz e fica para uma decisão própria.
 * A CSP se limita a frame-ancestors: uma política completa (script/style/font) precisa de nonce do Vite/Inertia
 * e de teste próprio antes de entrar; não é adicionada às cegas para não quebrar a interface.
 */
class SecurityHeaders
{
    public function handle(Request $request, Closure $next): Response
    {
        $response = $next($request);
        $response->headers->set('Content-Security-Policy', "frame-ancestors 'none'");
        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('Referrer-Policy', 'same-origin');
        if ($request->isSecure()) {
            $response->headers->set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
        }

        return $response;
    }
}
