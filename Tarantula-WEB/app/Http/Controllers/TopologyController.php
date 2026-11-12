<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use App\Support\OpsRead;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Tela Topologia (05-T6). A página só entrega a casca e as DICAS de papel (esconder o que o SERVER recusaria: `admin` = enlace manual, resolver conflito, vínculo e
 * obsolescência; `operate` = Redescobrir; Leitor não vê ações). O grafo, os enlaces e as operações chegam pelas rotas JSON de {@see TopologyApiController}: o layout é
 * calculado no navegador e nada do grafo é decidido aqui. Autorização final: SERVER.
 */
class TopologyController extends Controller
{
    public function index(Request $request, string $organizationId, ServerApi $api): Response
    {
        $user = $request->session()->get('server_user');

        return Inertia::render('Topology/Index', [
            'user' => $user, 'serverState' => 'ready', 'organizationId' => $organizationId,
            'caps' => OpsRead::caps($api, (string) $request->session()->get('server_token'), $organizationId, is_array($user) ? $user : null),
            'focus' => is_string($request->query('focus')) && preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D', $request->query('focus')) === 1 ? $request->query('focus') : null,
        ]);
    }
}
