<?php

namespace App\Services;

use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Pool;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;
use Psr\Http\Message\RequestInterface;
use Psr\Http\Message\ResponseInterface;

class ServerApi
{
    private const POOL_SIZE = 10;

    /** @var array<string,Response> GETs repetidos na MESMA requisição HTTP (instância escopada; nunca entre requisições). */
    private array $memo = [];

    /**
     * @param  bool  $slow  operações com Argon2id no SERVER (login, criar conta, trocar senha/TOTP) usam o
     *                      timeout longo (TARANTULA_SERVER_SLOW_TIMEOUT, padrão 20 s); as demais, o curto (padrão 5 s).
     */
    public function request(?string $token = null, bool $slow = false): PendingRequest
    {
        return $this->configure(Http::baseUrl(rtrim((string) config('services.tarantula.url'), '/')), $token, $slow);
    }

    /**
     * GET memoizado durante a requisição atual: lista de organizações e instância são lidas pelo layout e pela
     * tela. Só respostas obtidas são guardadas (falha de conexão lança e não fica memorizada).
     */
    public function getOnce(string $token, string $path): Response
    {
        return $this->memo[$token.'|'.$path] ??= $this->request($token)->get($path);
    }

    /**
     * GETs em paralelo (mesma configuração de request()), em blocos de {@see self::POOL_SIZE} para não
     * abrir centenas de conexões de uma vez. Retorna id => Response, ou a exceção de conexão quando aquela
     * chamada falhou: quem consome trata cada falha separadamente.
     *
     * @param  array<string,string>  $paths  id => caminho
     * @return array<string,mixed>
     */
    public function getMany(string $token, array $paths): array
    {
        $base = rtrim((string) config('services.tarantula.url'), '/');
        $results = [];
        foreach (array_chunk($paths, self::POOL_SIZE, preserve_keys: true) as $chunk) {
            $results += Http::pool(function (Pool $pool) use ($chunk, $token, $base): array {
                $requests = [];
                foreach ($chunk as $id => $path) {
                    $requests[(string) $id] = $this->configure($pool->as((string) $id)->baseUrl($base), $token)->get($path);
                }

                return $requests;
            });
        }

        return $results;
    }

    private function configure(PendingRequest $request, ?string $token, bool $slow = false): PendingRequest
    {
        $timeout = (int) config($slow ? 'services.tarantula.slow_timeout' : 'services.tarantula.timeout', $slow ? 20 : 5);
        $request = $request->acceptJson()->timeout($timeout)->connectTimeout(2)->withMiddleware($this->trackPasswordChange(...));

        return $token ? $request->withToken($token) : $request;
    }

    /**
     * Troca obrigatória de senha (DEC-108): o SERVER é a autoridade; a WEB só espelha o que ele diz na sessão do
     * navegador (`must_change_password`) para redirecionar cedo. Qualquer chamada que receba
     * `403 password_change_required` liga o espelho, e `GET /auth/me` o liga ou desliga. O middleware
     * `EnforcePasswordChange` troca a resposta de QUALQUER controlador por um redirecionamento quando o espelho
     * ligou durante a requisição, sem que cada controlador conheça o caso.
     */
    private function trackPasswordChange(callable $handler): callable
    {
        return fn (RequestInterface $request, array $options) => $handler($request, $options)
            ->then(function (ResponseInterface $response) use ($request) {
                $this->mirrorPasswordChange($request, $response);

                return $response;
            });
    }

    /**
     * `password_check_organizations` do SERVER (id e nome das organizações que exigem a consulta), só com a forma esperada.
     *
     * @return list<array{id:string,name:string}>
     */
    public static function passwordCheckOrganizations(mixed $list): array
    {
        $result = [];
        foreach (is_array($list) ? $list : [] as $item) {
            if (is_array($item) && is_string($item['id'] ?? null) && is_string($item['name'] ?? null) && preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D', $item['id']) === 1) {
                $result[] = ['id' => $item['id'], 'name' => $item['name']];
            }
        }

        return $result;
    }

    private function mirrorPasswordChange(RequestInterface $request, ResponseInterface $response): void
    {
        $status = $response->getStatusCode();
        $isMe = $status === 200 && str_ends_with($request->getUri()->getPath(), '/api/v1/auth/me');
        if (($status !== 403 && ! $isMe) || ! $request->hasHeader('Authorization')) {
            return;
        }
        $http = request();
        if (! $http->hasSession()) {
            return;
        }
        $stream = $response->getBody();
        $body = json_decode((string) $stream, true);
        if ($stream->isSeekable()) {
            $stream->rewind();
        }
        if ($isMe && is_array($body) && is_bool($body['must_change_password'] ?? null)) {
            $http->session()->put('must_change_password', $body['must_change_password']);
            // DEC-111: com a pendência o SERVER diz onde a consulta está ligada; sem pendência não há lista.
            $body['must_change_password']
                ? $http->session()->put('password_check_organizations', self::passwordCheckOrganizations($body['password_check_organizations'] ?? null))
                : $http->session()->forget('password_check_organizations');
        } elseif ($status === 403 && is_array($body) && ($body['code'] ?? null) === 'password_change_required') {
            $http->session()->put('must_change_password', true);
        }
    }
}
