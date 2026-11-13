<?php

namespace App\Http\Controllers;

use App\Services\ServerApi;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\StreamedResponse;

/**
 * Download da gravação de uma sessão de terminal (05-T7, M12; 05-T9 W9-13). O SERVER decifra pedaço a pedaço e transmite NDJSON; esta rota
 * REPASSA o fluxo ao navegador sem acumular: nem em memória (além de um pedaço), nem em arquivo temporário, cache, sessão ou log, e sem
 * deixar o corpo no registro do `ServerApi`. Não decifra, não interpreta, não guarda. Quem pode (`terminal_recording.read`), a auditoria
 * antes do primeiro byte e o `404` de sessão não gravada são do SERVER; o PHP só mostra a recusa dele (sem texto: a gravação não é página).
 */
class TerminalRecordingController extends Controller
{
    /** Pedaço lido do SERVER e entregue ao navegador de cada vez. */
    private const CHUNK = 65536;

    /**
     * Espera máxima por um pedaço (silêncio do SERVER), NÃO o tempo total: o `timeout` do Guzzle é um prazo de relógio da resposta inteira e
     * cortaria em silêncio uma gravação de 64 MiB que passasse de 30 s (o arquivo sairia truncado, sem erro visível). Aqui o prazo total é
     * desligado (`timeout` 0) e só um SERVER parado por 30 s derruba o repasse. Requisito de implantação: o `stream` do Guzzle usa o
     * StreamHandler do PHP (`allow_url_fopen` ligado) e o `max_execution_time` do PHP não pode ser menor que a transferência (zerado abaixo).
     */
    private const READ_TIMEOUT = 30;

    public function download(Request $request, string $organizationId, string $sessionId, ServerApi $api): StreamedResponse|RedirectResponse
    {
        try {
            $response = $api->request((string) $request->session()->get('server_token'))
                ->withOptions(['stream' => true, 'timeout' => 0, 'read_timeout' => self::READ_TIMEOUT])->accept('application/x-ndjson')
                ->get('/api/v1/organizations/'.rawurlencode($organizationId).'/terminal-sessions/'.rawurlencode($sessionId).'/recording');
        } catch (\Throwable) {
            abort(503);
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if (! $response->successful()) {
            // 403/404 do SERVER seguem como estão (sem dizer o motivo); o resto (5xx, forma inesperada) é "indisponível".
            abort(in_array($response->status(), [403, 404], true) ? $response->status() : 503);
        }
        $body = $response->toPsrResponse()->getBody();

        return response()->stream(function () use ($body): void {
            // O tempo de execução do PHP não pode cortar o fluxo no meio (o teto de 64 MiB é do SERVER); falha de leitura PROPAGA: com os
            // cabeçalhos já enviados, o servidor web encerra a conexão e o navegador marca o download como falho, nunca como completo.
            @set_time_limit(0);
            try {
                while (! $body->eof()) {
                    echo $body->read(self::CHUNK);
                    flush();
                }
            } finally {
                $body->close();
            }
        }, 200, [
            'Content-Type' => 'application/x-ndjson',
            'Content-Disposition' => 'attachment; filename="terminal-'.preg_replace('/[^0-9a-f]/', '', $sessionId).'.ndjson"',
            'X-Content-Type-Options' => 'nosniff',
            'Cache-Control' => 'no-store',
            // nginx: sem buffering do corpo (a gravação não pode acumular no proxy nem esperar o fim para chegar); gzip também fica desligado nesta rota.
            'X-Accel-Buffering' => 'no',
        ]);
    }
}
