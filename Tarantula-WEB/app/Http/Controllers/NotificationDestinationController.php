<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\SendsV4Mutations;
use App\Services\ServerApi;
use App\Support\OpsRead;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Destinos de webhook da INSTALAÇÃO (04-T9, P-43): lista de hosts que um webhook pode alcançar, fora de qualquer organização e só do
 * administrador global (os demais recebem `403` do SERVER). Fechada por padrão: sem entrada, nenhum webhook sai do SERVER. A tela só
 * mostra e envia; o SERVER valida o host (nome, `*.sufixo` ou IPv4 canônico; nunca localhost, metadados, IPv6 ou loopback sem `allow_private`).
 */
class NotificationDestinationController extends Controller
{
    use SendsV4Mutations;

    private const DESTINATION = ['id' => 's', 'kind' => 's', 'host' => 's', 'port' => 'i', 'allow_private' => 'b', 'note' => '?s', 'revision' => 'i', 'created_at_unix_seconds' => 'i'];

    private const FIELDS = ['host' => 'host', 'port' => 'port', 'allow_private' => 'allow_private', 'note' => 'note'];

    public function show(Request $request, ServerApi $api): Response|RedirectResponse
    {
        $read = OpsRead::get($api, (string) $request->session()->get('server_token'), '/api/v1/notification-destinations');
        if ($read['state'] === 'expired') {
            return $this->expired($request);
        }
        $rows = $read['state'] === 'ready' ? OpsRead::rows($read['json']['data'] ?? null, self::DESTINATION) : null;
        $state = $read['state'] === 'ready' && $rows === null ? 'unavailable' : $read['state'];

        return Inertia::render('Settings/NotificationDestinations', [
            'user' => $request->session()->get('server_user'), 'serverState' => 'ready', 'state' => $state, 'destinations' => $state === 'ready' ? $rows : [],
            'success' => $request->session()->get('success'),
        ]);
    }

    public function store(Request $request, ServerApi $api): RedirectResponse
    {
        $built = $this->body($request, false);
        if ($built instanceof RedirectResponse) {
            return $built;
        }
        $response = $this->mutateV4($request, $api, 'POST', '/api/v1/notification-destinations', $built, [], 'destination', self::FIELDS, [
            'destination_exists' => ['host', 'Este host e porta já estão na lista.'],
            'destination_limit_reached' => ['destination', 'A lista já tem 200 entradas, o limite.'],
            ...$this->problems(),
        ]);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Destino liberado no SERVER. Webhooks de qualquer organização já podem alcançar este host.');
    }

    public function update(Request $request, string $destinationId, ServerApi $api): RedirectResponse
    {
        $built = $this->body($request, true);
        if ($built instanceof RedirectResponse) {
            return $built;
        }
        $response = $this->mutateV4($request, $api, 'PUT', '/api/v1/notification-destinations/'.rawurlencode($destinationId), $built, ['If-Match' => '"'.$request->integer('revision').'"'], 'destination', self::FIELDS, [
            'destination_exists' => ['host', 'Este host e porta já estão na lista.'],
            'status:412' => ['revision', 'A entrada mudou desde a leitura. Os dados foram recarregados; revise e repita.'],
            'status:428' => ['revision', 'A entrada mudou desde a leitura. Os dados foram recarregados; revise e repita.'],
            ...$this->problems(),
        ]);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Destino atualizado no SERVER.');
    }

    public function destroy(Request $request, string $destinationId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['revision' => ['required', 'integer', 'min:1'], 'confirm' => ['accepted']]);
        $response = $this->mutateV4($request, $api, 'DELETE', '/api/v1/notification-destinations/'.rawurlencode($destinationId), null, ['If-Match' => '"'.$input['revision'].'"'], 'destination', [], [
            'status:412' => ['revision', 'A entrada mudou desde a leitura. Os dados foram recarregados; revise e repita.'],
            'status:428' => ['revision', 'A entrada mudou desde a leitura. Os dados foram recarregados; revise e repita.'],
            ...$this->problems(),
        ], sameKey: false);

        return $response instanceof RedirectResponse ? $response : back()->with('success', 'Destino removido no SERVER: webhooks para este host deixam de sair.');
    }

    /** @return array<string,mixed>|RedirectResponse */
    private function body(Request $request, bool $replacing): array|RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'host' => ['required', 'string', 'max:253'], 'port' => ['required', 'integer', 'between:1,65535'], 'allow_private' => ['required', 'boolean'],
            'note' => ['nullable', 'string', 'max:200'], 'revision' => [$replacing ? 'required' : 'nullable', 'integer', 'min:1'],
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();

        return ['kind' => 'webhook', 'host' => $input['host'], 'port' => (int) $input['port'], 'allow_private' => (bool) $input['allow_private'], 'note' => $input['note'] ?? ''];
    }

    /** @return array<string,array{0:string,1:string}> */
    private function problems(): array
    {
        return [
            'status:403' => ['destination', 'Só o administrador global gerencia a lista de destinos da instalação. O SERVER recusou.'],
            'status:404' => ['destination', 'Entrada não encontrada.'],
            'status:409' => ['destination', 'O estado mudou. Recarregue a página e tente de novo.'],
            'status:413' => ['destination', 'O conteúdo enviado é grande demais.'],
        ];
    }
}
