<?php

namespace App\Http\Middleware;

use App\Http\Controllers\Controller;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class RequireServerSession
{
    public function handle(Request $request, Closure $next): Response
    {
        $session = $request->session();
        if (! $session->has('server_token')) {
            return redirect()->route('login');
        }

        // Expiração absoluta (DEC-061/102): a WEB só espelha o fim da sessão; o SERVER é a autoridade.
        // Sessão sem carimbo (anterior a esta regra) começa a contar agora.
        $startedAt = $session->get('server_session_started_at');
        if (! is_int($startedAt)) {
            $session->put('server_session_started_at', $startedAt = now()->timestamp);
        }
        if (now()->timestamp - $startedAt >= (int) config('session.absolute_lifetime') * 60) {
            return Controller::expired($request);
        }

        return $next($request);
    }
}
