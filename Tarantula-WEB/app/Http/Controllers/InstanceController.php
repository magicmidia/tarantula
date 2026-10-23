<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Inertia\Inertia;
use Inertia\Response;

/** Configurações > Geral (DEC-094). O SERVER decide tudo; aqui só se adaptam chamadas e mensagens. */
class InstanceController extends Controller
{
    public function index(Request $request, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        try {
            $identity = $api->request($token)->get('/api/v1/auth/me');
            $instance = $api->request($token)->get('/api/v1/instance');
        } catch (\Throwable) {
            return $this->render($request, null, null);
        }
        if ($identity->unauthorized() || $instance->unauthorized()) {
            return $this->expired($request);
        }
        if (! $identity->successful() || ! $instance->successful() || ! is_string($instance->json('instance_name'))) {
            return $this->render($request, null, null);
        }

        return $this->render($request, $identity->json(), $instance->json());
    }

    public function update(Request $request, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'revision' => ['required', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
            'instance_name' => ['sometimes', 'required', 'string', 'max:80'],
            'public_url' => ['sometimes', 'nullable', 'string', 'max:2048'],
            'timezone' => ['sometimes', 'required', 'string', 'max:64'],
            // Os idiomas aceitos são do SERVER (DEC-094/034); aqui só o tamanho.
            'locale' => ['sometimes', 'required', 'string', 'max:16'],
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();
        $body = array_intersect_key($input, array_flip(['instance_name', 'public_url', 'timezone', 'locale']));
        if (array_key_exists('public_url', $body) && ($body['public_url'] ?? '') === '') {
            unset($body['public_url']);
            $body['clear_fields'] = ['public_url'];
        }
        if ($body === []) {
            return back()->withErrors(['instance' => 'Nenhuma alteração para salvar.']);
        }

        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withHeaders(['If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key']])
                ->patch('/api/v1/instance', $body);
        } catch (\Throwable) {
            return $this->uncertain('instance');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain('instance');
        }
        if ($response->status() === 400 && ($fields = self::serverFieldErrors($response, ['instance_name', 'public_url', 'timezone'], 'instance')) !== []) {
            return back()->withErrors($fields);
        }
        if (! $response->successful()) {
            return back()->withErrors(['instance' => match ($response->status()) {
                400 => 'O SERVER recusou os valores: confira o nome, a URL pública (http ou https, sem usuário nem fragmento) e o fuso horário.',
                403 => 'Somente um administrador global pode alterar as configurações gerais.',
                409 => 'A chave de operação foi reutilizada com dados diferentes. Tente salvar novamente.',
                412 => 'As configurações foram alteradas por outra pessoa. Os valores abaixo foram atualizados; revise e aplique novamente.',
                default => 'Não foi possível alterar as configurações gerais.',
            }]);
        }

        return redirect()->route('settings.general')->with('success', 'Configurações gerais atualizadas pelo SERVER.');
    }

    private function render(Request $request, ?array $user, ?array $instance): Response
    {
        return Inertia::render('Settings/General', [
            'user' => $user ?? $request->session()->get('server_user'),
            'serverState' => $instance === null ? 'unavailable' : 'ready',
            'instance' => $instance,
            'success' => $request->session()->get('success'),
        ]);
    }
}
