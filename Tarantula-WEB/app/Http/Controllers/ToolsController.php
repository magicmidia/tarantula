<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use App\Support\OpsRead;
use Illuminate\Http\Request;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Tela Ferramentas (05-T10): abas Scanner de rede (descoberta), Verificador de portas e Editor de sub-redes. A página só entrega a casca e as DICAS de papel (esconder o
 * que o SERVER recusaria; ele decide cada ação e devolve o código). Os dados chegam pelas rotas JSON de {@see ToolsDiscoveryController} e {@see ToolsPortCheckController}.
 * O editor de sub-redes é cálculo no cliente (nenhuma chamada ao SERVER, salvo "Criar site com esta rede", que usa a rota de sites existente).
 */
class ToolsController extends Controller
{
    private const TABS = ['scanner', 'portas', 'subredes'];

    public function index(Request $request, string $organizationId, ServerApi $api): Response
    {
        $user = $request->session()->get('server_user');
        $tab = OpsRead::oneOf($request->query('tab'), self::TABS) ?? 'scanner';

        return Inertia::render('Tools/Index', [
            'user' => $user, 'serverState' => 'ready', 'organizationId' => $organizationId, 'tab' => $tab,
            'caps' => OpsRead::caps($api, (string) $request->session()->get('server_token'), $organizationId, is_array($user) ? $user : null),
        ]);
    }
}
