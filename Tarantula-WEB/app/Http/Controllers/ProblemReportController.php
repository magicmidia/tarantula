<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\SendsV4Mutations;
use App\Services\ServerApi;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Http\Response as HttpResponse;
use Illuminate\Support\Facades\Validator;

/**
 * Relatório de problema (04-T11/T14): o SERVER monta o pacote sanitizado (24 h de validade, até 1 MiB) e esta tela só pede e oferece o
 * download. Descrição com segredo suspeito volta como erro do campo `description`. Não há destino externo (a API não o oferece hoje):
 * nenhum "Bugtracker" nem envio a terceiros.
 */
class ProblemReportController extends Controller
{
    use SendsV4Mutations;

    public function store(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'screen' => ['required', 'string', 'max:64', 'regex:/^[A-Za-z0-9_.\/-]+$/D'], 'description' => ['nullable', 'string', 'max:2000'],
            'agent_id' => ['nullable', 'string', 'regex:/^[0-9a-fA-F]{32}$/D'], 'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();
        $body = ['screen' => $input['screen']];
        foreach (['description', 'agent_id'] as $key) {
            if (($input[$key] ?? null) !== null && $input[$key] !== '') {
                $body[$key] = $input[$key];
            }
        }

        $response = $this->mutateV4($request, $api, 'POST', '/api/v1/organizations/'.rawurlencode($organizationId).'/problem-reports', $body, ['Idempotency-Key' => $input['idempotency_key']], 'report',
            ['description' => 'description', 'screen' => 'screen', 'agent_id' => 'agent_id'], [
                'status:403' => ['report', 'Só administradores e operadores de uma organização ativa geram relatório de problema. O SERVER recusou.'],
                'status:404' => ['report', 'Organização ou AGENT não encontrado.'],
                'status:409' => ['report', 'A chave de operação foi reutilizada com outro conteúdo. Feche e abra o diálogo de novo.'],
                'status:413' => ['report', 'O conteúdo enviado é grande demais.'],
                'status:429' => ['report', 'Relatórios demais em pouco tempo. Aguarde um instante.'],
            ]);
        if ($response instanceof RedirectResponse) {
            return $response;
        }
        $report = $response->json();
        if (! is_array($report) || ! is_string($report['id'] ?? null) || ! is_int($report['size_bytes'] ?? null) || ! is_int($report['expires_at_unix_seconds'] ?? null)) {
            return $this->uncertain('report');
        }

        return back()->with('problemReport', ['id' => $report['id'], 'organization_id' => $organizationId, 'size_bytes' => $report['size_bytes'], 'expires_at_unix_seconds' => $report['expires_at_unix_seconds']]);
    }

    public function download(Request $request, string $organizationId, string $reportId, ServerApi $api): HttpResponse|RedirectResponse
    {
        try {
            $response = $api->request((string) $request->session()->get('server_token'), slow: true)->get('/api/v1/organizations/'.rawurlencode($organizationId).'/problem-reports/'.rawurlencode($reportId).'/download');
        } catch (\Throwable) {
            return back()->with('logDownloadError', 'Não foi possível baixar o relatório: o SERVER não respondeu.');
        }
        if ($response->unauthorized()) {
            return $this->expired($request);
        }
        if (! $response->successful()) {
            return back()->with('logDownloadError', match (true) {
                $response->status() === 404 => 'O relatório não está mais disponível (vale 24 horas) ou não é seu.',
                $response->status() === 403 => 'Sua conta não pode baixar este relatório.',
                default => 'O SERVER não conseguiu entregar o relatório agora. Tente de novo: ele continua valendo por 24 horas.',
            });
        }

        return response($response->body(), 200, [
            'Content-Type' => 'application/json', 'Content-Disposition' => 'attachment; filename="relatorio-de-problema-'.preg_replace('/[^A-Za-z0-9._-]/', '', $reportId).'.json"',
            'Cache-Control' => 'no-store', 'X-Content-Type-Options' => 'nosniff',
        ]);
    }
}
