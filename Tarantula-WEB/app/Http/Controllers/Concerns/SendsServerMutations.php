<?php

namespace App\Http\Controllers\Concerns;

use App\Services\ServerApi;
use Illuminate\Http\Client\Response as ServerResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;

/**
 * Uma mutação ao SERVER com o tratamento comum da WEB (DEC-034/102): o PHP só repassa e traduz o resultado.
 * Falha de transporte e 5xx são resultado INCERTO (o SERVER pode ter aplicado); 401 encerra a sessão da WEB; o
 * `errors` do 400 vira erro de campo; o resto vira a mensagem pt-BR escolhida pelo `code` do problema ou pelo status.
 * Quem chama devolve o redirecionamento de sucesso.
 */
trait SendsServerMutations
{
    /**
     * @param  array<string,string>  $headers  If-Match, Idempotency-Key etc.
     * @param  array<string,mixed>|null  $body  JSON; null = sem corpo
     * @param  string  $key  campo geral do erro (`user`, `membership`...)
     * @param  array<int|string,string>|array<int,string>  $fields  campos do SERVER (lista) ou servidor => formulário (mapa)
     * @param  array<int|string,array{0:string,1:string}>  $problems  `code` do problema ou status => [campo, mensagem]
     * @param  bool  $sameKey  ver Controller::uncertain
     */
    protected function mutate(Request $request, ServerApi $api, string $method, string $path, ?array $body, array $headers, string $key, array $fields, array $problems, bool $sameKey = true): ServerResponse|RedirectResponse
    {
        try {
            $pending = $api->request((string) $request->session()->get('server_token'))->withHeaders($headers);
            $response = $body === null ? $pending->send($method, $path) : $pending->send($method, $path, ['json' => $body]);
        } catch (\Throwable) {
            return $this->uncertain($key, $sameKey);
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if ($response->serverError()) {
            return $this->uncertain($key, $sameKey);
        }
        if ($response->status() === 400 && ($errors = self::serverFieldErrors($response, $fields, $key)) !== []) {
            return back()->withErrors($errors);
        }
        if (! $response->successful()) {
            $code = $response->json('code');
            [$field, $message] = (is_string($code) ? $problems[$code] ?? null : null) ?? $problems[$response->status()] ?? [$key, 'O SERVER recusou a operação.'];

            return back()->withErrors([$field => $message]);
        }

        return $response;
    }
}
