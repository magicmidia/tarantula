<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\SendsV4Mutations;
use App\Services\ServerApi;
use Illuminate\Http\Client\Response as ServerReply;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;
use Inertia\Inertia;
use Inertia\Response;

/**
 * Retenção do histórico de configurações (03-T16, DEC-027/128): a WEB só adapta as chamadas. Quem decide o que sai (idade E
 * quantidade, protegidas, referenciadas, versão atual), a carência de 24 h e a exclusão é o SERVER. A política vem desligada;
 * qualquer membro a lê, só administradores a mudam, estimam, executam e protegem versões.
 */
class RetentionController extends Controller
{
    use SendsV4Mutations;

    private const FIELDS = ['enabled' => 'enabled', 'max_age_days' => 'max_age_days', 'keep_versions' => 'keep_versions'];

    /** Contagens e indicador de `RetentionRun`: só estes membros, todos inteiros ou booleano, voltam à tela. */
    private const RUN_COUNTS = ['versions', 'logical_bytes', 'collections', 'artifacts', 'artifact_bytes', 'assets', 'files_removed', 'files_failed', 'tombstones_removed'];

    public function show(Request $request, string $organizationId, ServerApi $api): Response|RedirectResponse
    {
        $token = (string) $request->session()->get('server_token');
        $base = $this->base($organizationId);
        try {
            $policy = $api->request($token)->get($base.'/retention-policy');
            // A estimativa é a decisão da purga (só administradores): 200 = administra; 403 = só consulta.
            $estimate = $api->request($token)->get($base.'/retention/estimate');
        } catch (\Throwable) {
            return $this->render($request, $organizationId, ['state' => 'unavailable']);
        }
        if ($policy->unauthorized() || $estimate->unauthorized()) {
            return $this->expired($request);
        }
        if ($policy->status() === 404) {
            abort(404);
        }
        if ($policy->status() === 403) {
            return $this->render($request, $organizationId, ['state' => 'forbidden']);
        }
        $parsed = $this->policy($policy);
        if ($parsed === null) {
            return $this->render($request, $organizationId, ['state' => 'unavailable']);
        }

        $numbers = $estimate->successful() ? $this->estimate($estimate) : null;

        return $this->render($request, $organizationId, [
            'state' => 'ready',
            'policy' => $parsed,
            'canManage' => $estimate->successful(),
            'estimate' => $numbers,
            'estimateState' => match (true) {
                $numbers !== null => 'ready',
                $estimate->status() === 403 => 'forbidden',
                default => 'unavailable',
            },
        ]);
    }

    public function update(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $validator = Validator::make($request->all(), [
            'enabled' => ['required', 'boolean'],
            'max_age_days' => ['nullable', 'integer'],
            'keep_versions' => ['nullable', 'integer'],
            'revision' => ['required', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ]);
        if ($validator->fails()) {
            return back()->withErrors($validator->errors());
        }
        $input = $validator->validated();

        $response = $this->mutateV4($request, $api, 'PUT', $this->base($organizationId).'/retention-policy', [
            'enabled' => (bool) $input['enabled'],
            'max_age_days' => $input['max_age_days'] ?? null,
            'keep_versions' => $input['keep_versions'] ?? null,
        ], ['If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key']], 'retention', self::FIELDS, [
            403 => ['retention', 'Só administradores da organização mudam a política de retenção. O SERVER recusou a operação.'],
            404 => ['retention', 'Organização não encontrada.'],
            409 => ['retention', 'A chave de operação foi reutilizada com outros dados. Recarregue a página e tente de novo.'],
            412 => ['revision', 'A política mudou desde a leitura. Os valores foram recarregados; revise e aplique de novo.'],
        ]);
        if ($response instanceof RedirectResponse) {
            return $response;
        }
        $saved = $response->json('enabled');

        return back()->with('success', $saved === true
            ? 'Política de retenção gravada e ligada pelo SERVER. O que ficou mais severo só passa a valer depois da carência de 24 horas.'
            : 'Política de retenção gravada pelo SERVER. Está desligada: nenhuma versão é removida.');
    }

    /** Execução manual: exige a confirmação específica da tela; o SERVER faz uma rodada limitada e diz se terminou. */
    public function run(Request $request, string $organizationId, ServerApi $api): RedirectResponse
    {
        $request->validate(['confirm' => ['accepted']]);

        $response = $this->mutateV4($request, $api, 'POST', $this->base($organizationId).'/retention/runs', null, [], 'retention', [], [
            'retention_run_in_progress' => ['retention', 'Já há uma execução de retenção em andamento nesta organização. Aguarde terminar e confira o resultado.'],
            'artifact_storage_unavailable' => ['retention', 'O SERVER está sem armazenamento de artefatos: nada foi removido.'],
            403 => ['retention', 'Só administradores da organização executam a retenção (e a organização não pode estar suspensa).'],
            404 => ['retention', 'Organização não encontrada.'],
        ], sameKey: false);
        if ($response instanceof RedirectResponse) {
            return $response;
        }
        $run = $this->runResult($response);
        if ($run === null) {
            return $this->uncertain('retention', sameKey: false);
        }

        return back()->with('success', $run['complete']
            ? 'Execução de retenção concluída pelo SERVER.'
            : 'Execução de retenção feita pelo SERVER, mas ainda resta trabalho (limite de lote, dispositivo em ingestão ou arquivo que não saiu). Execute de novo ou aguarde a rotina agendada.')
            ->with('retentionRun', $run);
    }

    /** Proteção contra a retenção de uma versão (a UI fica no Histórico do dispositivo). Só administradores. */
    public function protect(Request $request, string $organizationId, string $assetId, string $versionId, ServerApi $api): RedirectResponse
    {
        return $this->toggleProtection($request, $api, 'PUT', $organizationId, $assetId, $versionId, 'Versão protegida: a retenção automática não a remove.');
    }

    public function unprotect(Request $request, string $organizationId, string $assetId, string $versionId, ServerApi $api): RedirectResponse
    {
        return $this->toggleProtection($request, $api, 'DELETE', $organizationId, $assetId, $versionId, 'Proteção removida: a versão volta a seguir a política de retenção.');
    }

    private function toggleProtection(Request $request, ServerApi $api, string $method, string $organizationId, string $assetId, string $versionId, string $success): RedirectResponse
    {
        $response = $this->mutateV4($request, $api, $method, $this->base($organizationId).'/assets/'.rawurlencode($assetId).'/versions/'.rawurlencode($versionId).'/protection', null, [], 'retention', [], [
            403 => ['retention', 'Só administradores da organização protegem versões da retenção.'],
            404 => ['retention', 'Versão não encontrada neste dispositivo (ou o dispositivo foi excluído).'],
        ]);

        return $response instanceof RedirectResponse ? $response : back()->with('success', $success);
    }

    private function base(string $organizationId): string
    {
        return '/api/v1/organizations/'.rawurlencode($organizationId);
    }

    /** @return array{organization_id:string,enabled:bool,max_age_days:?int,keep_versions:?int,revision:int}|null */
    private function policy(ServerReply $response): ?array
    {
        $json = $response->successful() ? $response->json() : null;
        if (! is_array($json) || ! is_bool($json['enabled'] ?? null) || ! is_int($json['revision'] ?? null)
            || ! (($json['max_age_days'] ?? null) === null || is_int($json['max_age_days'])) || ! (($json['keep_versions'] ?? null) === null || is_int($json['keep_versions']))) {
            return null;
        }

        return ['organization_id' => (string) ($json['organization_id'] ?? ''), 'enabled' => $json['enabled'], 'max_age_days' => $json['max_age_days'] ?? null,
            'keep_versions' => $json['keep_versions'] ?? null, 'revision' => $json['revision']];
    }

    /** @return array<string,int|bool>|null */
    private function estimate(ServerReply $response): ?array
    {
        $json = $response->json();
        $out = [];
        foreach (['policy_revision', 'versions', 'logical_bytes', 'assets', 'pending_files'] as $key) {
            if (! is_array($json) || ! is_int($json[$key] ?? null) || $json[$key] < 0) {
                return null;
            }
            $out[$key] = $json[$key];
        }
        if (! is_bool($json['enabled'] ?? null)) {
            return null;
        }

        return ['enabled' => $json['enabled']] + $out;
    }

    /** @return array<string,int|bool>|null */
    private function runResult(ServerReply $response): ?array
    {
        $json = $response->json();
        $out = [];
        foreach (self::RUN_COUNTS as $key) {
            if (! is_array($json) || ! is_int($json[$key] ?? null) || $json[$key] < 0) {
                return null;
            }
            $out[$key] = $json[$key];
        }
        if (! is_bool($json['complete'] ?? null)) {
            return null;
        }

        return $out + ['complete' => $json['complete']];
    }

    /** @param array<string,mixed> $props */
    private function render(Request $request, string $organizationId, array $props): Response
    {
        return Inertia::render('Settings/Retention', $props + [
            'user' => $request->session()->get('server_user'),
            'serverState' => ($props['state'] ?? '') === 'unavailable' ? 'unavailable' : 'ready',
            'organizationId' => $organizationId,
            'policy' => null,
            'canManage' => false,
            'estimate' => null,
            'estimateState' => 'unavailable',
            'lastRun' => $request->session()->get('retentionRun'),
            'success' => $request->session()->get('success'),
        ]);
    }
}
