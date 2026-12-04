<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\RelaysCompliance;
use App\Services\ServerApi;
use App\Support\ComplianceShapes;
use Illuminate\Http\Client\Response;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Validator;

/**
 * Operações JSON das telas de Conformidade (04-T13): política (rascunho, publicar, retirar, duplicar, exceções), simulação, candidatos de
 * regras, prévia e confirmação de mudanças. O PHP só confere a forma e repassa ao SERVER (DEC-034): quem pode, o estado, o TOTP, a expiração
 * e cada limite são dele. O TOTP vai SÓ no corpo do SERVER (confirmar, resolver, desligar a confirmação): nunca em URL, sessão, log ou resposta.
 */
class ComplianceApiController extends Controller
{
    use RelaysCompliance;

    private const ID = ['required', 'string', 'regex:/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D'];

    private const TOTP = ['regex:/^[0-9]{6}$/D'];

    /** DEC-139: a prova de uma conta SEM segundo fator é a senha atual (nunca trimada, nunca devolvida, nunca em log). O SERVER decide qual vale. */
    private const PASSWORD = ['nullable', 'string', 'max:1024'];

    /** A prova que o navegador mandou, no corpo da chamada ao SERVER (só o que veio). @param array<string,mixed> $input @return array<string,string> */
    private static function proof(array $input): array
    {
        return array_filter(['totp_code' => $input['totp_code'] ?? null, 'current_password' => $input['current_password'] ?? null], fn ($value) => is_string($value) && $value !== '');
    }

    private const OUTCOMES = ['violation', 'insufficient_data', 'error'];

    // ---------------------------------------------------------------- Visão geral (cartões "Conformidade por site" e "Divergências recentes")

    /** Dados dos dois cartões da Visão geral. `part=summary` traz a conformidade por site (com o nome do site); `part=changes`, as divergências mais recentes. */
    public function overview(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['part' => ['required', 'in:summary,changes']], idempotent: false);
        if ($input instanceof JsonResponse) {
            return $input;
        }
        if ($input['part'] === 'changes') {
            return $this->relay($request, $api, 'GET', $this->org($organizationId).'/compliance/changes?limit=5', null, [], false,
                fn (mixed $json): ?array => is_array($json) && ($rows = ComplianceShapes::list($json['data'] ?? null, ComplianceShapes::CHANGE)) !== null ? ['changes' => $rows] : null);
        }
        $names = [];
        $sites = $api->getMany((string) $request->session()->get('server_token'), ['s' => $this->org($organizationId).'/sites?limit=100'])['s'] ?? null;
        foreach ($sites instanceof Response && $sites->successful() && is_array($sites->json('data')) ? $sites->json('data') : [] as $site) {
            if (is_array($site) && is_string($site['id'] ?? null) && is_string($site['name'] ?? null)) {
                $names[$site['id']] = $site['name'];
            }
        }

        return $this->relay($request, $api, 'GET', $this->org($organizationId).'/compliance/summary?days=1', null, [], false, function (mixed $json) use ($names): ?array {
            $summary = ComplianceShapes::summary($json);

            return $summary === null ? null : ['totals' => $summary['totals'], 'sites' => array_map(fn (array $row): array => $row + ['name' => $row['site_id'] === null ? 'Sem site' : ($names[$row['site_id']] ?? $row['site_id'])], $summary['by_site'])];
        });
    }

    // ---------------------------------------------------------------- Políticas

    public function pickers(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $token = (string) $request->session()->get('server_token');
        try {
            $done = $api->getMany($token, ['sites' => $this->org($organizationId).'/sites?limit=100', 'models' => '/api/v1/models?limit=100']);
        } catch (\Throwable) {
            return response()->json(['ok' => false, 'state' => 'unavailable'], 200, ['Cache-Control' => 'no-store']);
        }
        foreach ($done as $reply) {
            if ($reply instanceof Response && $reply->unauthorized()) {
                self::expired($request);

                return response()->json(['ok' => false, 'state' => 'unauthorized'], 401, ['Cache-Control' => 'no-store']);
            }
        }
        $sites = ($done['sites'] ?? null) instanceof Response && $done['sites']->successful()
            ? ComplianceShapes::list($done['sites']->json('data'), ['id' => 's', 'name' => 's']) : null;
        $models = ($done['models'] ?? null) instanceof Response && $done['models']->successful()
            ? ComplianceShapes::list($done['models']->json('data'), ['model_id' => 's', 'vendor' => '?s', 'platform' => '?s', 'title' => '?s']) : null;
        if ($sites === null || $models === null) {
            return response()->json(['ok' => false, 'state' => 'unavailable'], 200, ['Cache-Control' => 'no-store']);
        }
        // O escopo guarda o id do modelo publicado, que se repete entre versões: cada um aparece uma vez.
        $seen = [];
        $unique = [];
        foreach ($models as $model) {
            if (! isset($seen[$model['model_id']])) {
                $seen[$model['model_id']] = true;
                $unique[] = $model;
            }
        }

        return response()->json(['ok' => true, 'data' => ['sites' => $sites, 'models' => $unique]], 200, ['Cache-Control' => 'no-store']);
    }

    public function create(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['document' => ['required', 'array']]);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->org($organizationId).'/policies', $input['document'],
            ['Idempotency-Key' => $input['idempotency_key']], true, ComplianceShapes::policy(...));
    }

    public function saveDraft(Request $request, string $organizationId, string $policyId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['document' => ['required', 'array'], 'row_version' => ['required', 'integer', 'min:1']]);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'PUT', $this->policy($organizationId, $policyId).'/draft', $input['document'],
            ['Idempotency-Key' => $input['idempotency_key'], 'If-Match' => '"'.$input['row_version'].'"'], true, ComplianceShapes::policy(...));
    }

    /** Cria um rascunho novo a partir de uma revisão publicada ("Restaurar esta versão" e o início da edição de uma política publicada): não publica. */
    public function restoreDraft(Request $request, string $organizationId, string $policyId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['from_revision' => ['required', 'integer', 'min:1']]);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->policy($organizationId, $policyId).'/draft', ['from_revision' => $input['from_revision']],
            ['Idempotency-Key' => $input['idempotency_key']], true, ComplianceShapes::policy(...));
    }

    public function discardDraft(Request $request, string $organizationId, string $policyId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['row_version' => ['nullable', 'integer', 'min:1']]);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'DELETE', $this->policy($organizationId, $policyId).'/draft', null,
            ['Idempotency-Key' => $input['idempotency_key']] + (($input['row_version'] ?? null) !== null ? ['If-Match' => '"'.$input['row_version'].'"'] : []), true, ComplianceShapes::policy(...));
    }

    public function publish(Request $request, string $organizationId, string $policyId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['row_version' => ['required', 'integer', 'min:1']]);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->policy($organizationId, $policyId).'/publish', null,
            ['Idempotency-Key' => $input['idempotency_key'], 'If-Match' => '"'.$input['row_version'].'"'], true, ComplianceShapes::policy(...));
    }

    /** Retirar é definitivo (sem reativação): a tela só pede depois de dizer isso. */
    public function retire(Request $request, string $organizationId, string $policyId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, []);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->policy($organizationId, $policyId).'/retire', null,
            ['Idempotency-Key' => $input['idempotency_key']], true, ComplianceShapes::policy(...));
    }

    public function duplicate(Request $request, string $organizationId, string $policyId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['name' => ['required', 'string', 'min:1', 'max:80']]);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->policy($organizationId, $policyId).'/duplicate', ['name' => $input['name']],
            ['Idempotency-Key' => $input['idempotency_key']], true, ComplianceShapes::policy(...));
    }

    public function revisionsDiff(Request $request, string $organizationId, string $policyId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['from' => ['required', 'regex:/^(draft|[1-9][0-9]{0,8})$/D'], 'to' => ['required', 'regex:/^(draft|[1-9][0-9]{0,8})$/D']], idempotent: false);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'GET', $this->policy($organizationId, $policyId).'/revisions/diff?'.http_build_query(['from' => $input['from'], 'to' => $input['to']]),
            null, [], false, fn (mixed $json): ?array => is_array($json) && is_array($json['diff'] ?? null) ? ['from' => $json['from'] ?? null, 'to' => $json['to'] ?? null, 'diff' => $json['diff']] : null);
    }

    // ---------------------------------------------------------------- Exceções

    public function createException(Request $request, string $organizationId, string $policyId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['asset_id' => self::ID, 'rule_id' => ['nullable', 'string', 'regex:/^[a-z][a-z0-9_]{0,31}$/D'], 'reason' => ['required', 'string', 'min:1', 'max:300'],
            'valid_until_unix_seconds' => ['required', 'integer', 'min:0', 'max:4102444800']]);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->policy($organizationId, $policyId).'/exceptions',
            ['asset_id' => $input['asset_id'], 'rule_id' => $input['rule_id'] ?? null, 'reason' => $input['reason'], 'valid_until_unix_seconds' => $input['valid_until_unix_seconds']],
            ['Idempotency-Key' => $input['idempotency_key']], true, fn (mixed $json): ?array => ComplianceShapes::pick($json, ComplianceShapes::EXCEPTION));
    }

    public function revokeException(Request $request, string $organizationId, string $policyId, string $exceptionId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, []);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'DELETE', $this->policy($organizationId, $policyId).'/exceptions/'.rawurlencode($exceptionId), null,
            ['Idempotency-Key' => $input['idempotency_key']], true, fn (mixed $json): ?array => ComplianceShapes::pick($json, ComplianceShapes::EXCEPTION));
    }

    // ---------------------------------------------------------------- Simulação e candidatos (nada disto grava política)

    public function simulate(Request $request, string $organizationId, string $policyId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['source' => ['required', 'regex:/^(draft|[1-9][0-9]{0,8})$/D']]);
        $source = $input instanceof JsonResponse ? null : ($input['source'] === 'draft' ? 'draft' : ['revision' => (int) $input['source']]);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->policy($organizationId, $policyId).'/simulate', ['source' => $source],
            ['Idempotency-Key' => $input['idempotency_key']], true, ComplianceShapes::simulation(...));
    }

    public function simulation(Request $request, string $organizationId, string $policyId, string $simulationId, ServerApi $api): JsonResponse
    {
        return $this->relay($request, $api, 'GET', $this->policy($organizationId, $policyId).'/simulations/'.rawurlencode($simulationId), null, [], false, ComplianceShapes::simulation(...));
    }

    public function cancelSimulation(Request $request, string $organizationId, string $policyId, string $simulationId, ServerApi $api): JsonResponse
    {
        return $this->relay($request, $api, 'POST', $this->policy($organizationId, $policyId).'/simulations/'.rawurlencode($simulationId).'/cancel', null, [], true, ComplianceShapes::simulation(...));
    }

    public function affected(Request $request, string $organizationId, string $policyId, string $simulationId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['cursor' => ['nullable', 'string', 'max:1024'], 'rule' => ['nullable', 'regex:/^[a-z][a-z0-9_]{0,31}$/D'], 'outcome' => ['nullable', 'in:'.implode(',', self::OUTCOMES)]], idempotent: false);
        if ($input instanceof JsonResponse) {
            return $input;
        }
        $query = ['limit' => 25] + array_filter(['cursor' => $input['cursor'] ?? null, 'rule' => $input['rule'] ?? null, 'outcome' => $input['outcome'] ?? null], fn ($v) => $v !== null);

        return $this->relay($request, $api, 'GET', $this->policy($organizationId, $policyId).'/simulations/'.rawurlencode($simulationId).'/affected?'.http_build_query($query), null, [], false, function (mixed $json): ?array {
            $rows = is_array($json) ? ComplianceShapes::list($json['data'] ?? null, ['rule_id' => 's', 'asset_id' => 's', 'hostname' => '?s', 'outcome' => 's', 'severity' => 's', 'reason' => '?s', 'evidence' => 'a'],
                function (array $row): ?array {
                    $row['evidence'] = ComplianceShapes::evidence($row['evidence']);

                    return $row['evidence'] === null ? null : $row;
                }) : null;
            $next = is_array($json) ? ($json['next_cursor'] ?? null) : null;

            return $rows === null ? null : ['data' => $rows, 'nextCursor' => is_string($next) && $next !== '' ? $next : null];
        });
    }

    /** Candidatos de regras a partir de uma versão de um ativo (importar de referência). Nunca grava: a pessoa revisa e põe no rascunho. */
    public function importReference(Request $request, string $organizationId, string $policyId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['asset_id' => self::ID, 'version_id' => ['nullable', 'regex:/^[0-9a-f]{32}$/D']], idempotent: false);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->policy($organizationId, $policyId).'/import-reference',
            ['asset_id' => $input['asset_id']] + (($input['version_id'] ?? null) !== null ? ['version_id' => $input['version_id']] : []), [], false, ComplianceShapes::candidates(...));
    }

    /** Candidatos a partir da diferença entre duas versões do mesmo ativo ("Gerar a partir das diferenças"). Nunca grava. */
    public function fromDiff(Request $request, string $organizationId, string $policyId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['asset_id' => self::ID, 'from_version' => ['required', 'regex:/^[0-9a-f]{32}$/D'], 'to_version' => ['required', 'regex:/^[0-9a-f]{32}$/D']], idempotent: false);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->policy($organizationId, $policyId).'/from-diff',
            ['asset_id' => $input['asset_id'], 'from_version' => $input['from_version'], 'to_version' => $input['to_version']], [], false, ComplianceShapes::candidates(...));
    }

    /** Busca de ativo para escolher a referência (nome e id apenas). */
    public function assets(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['q' => ['nullable', 'string', 'max:128'], 'asset' => ['nullable', 'regex:/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D']], idempotent: false);
        if ($input instanceof JsonResponse) {
            return $input;
        }
        if (($input['asset'] ?? null) !== null) {
            $path = $this->org($organizationId).'/assets/'.rawurlencode($input['asset']).'/versions?limit=20';

            return $this->relay($request, $api, 'GET', $path, null, [], false, fn (mixed $json): ?array => is_array($json) ? ['versions' => ComplianceShapes::list($json['data'] ?? null, ['id' => 's', 'created_at_unix_seconds' => '?i'])] : null);
        }
        $path = $this->org($organizationId).'/assets?'.http_build_query(['limit' => 10] + (($input['q'] ?? null) !== null ? ['q' => $input['q']] : []));

        return $this->relay($request, $api, 'GET', $path, null, [], false, fn (mixed $json): ?array => is_array($json) ? ['assets' => ComplianceShapes::list($json['data'] ?? null, ['id' => 's', 'hostname' => 's'])] : null);
    }

    // ---------------------------------------------------------------- Mudanças

    /** Prévia: comandos renderizados pelo modelo e os bloqueios. Não muda nada que alguém aja em cima. */
    public function previewChange(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['asset_id' => self::ID, 'steps' => ['required', 'array', 'min:1', 'max:20'], ...$this->stepRules()], idempotent: false);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->org($organizationId).'/changes/preview',
            ['asset_id' => $input['asset_id'], 'steps' => $this->steps($input['steps'])], [], false, ComplianceShapes::preview(...));
    }

    /** Restaurar uma versão (DEC-019): o SERVER deriva os passos da diferença e os limita ao que o modelo escreve; aqui só a prévia, que segue o fluxo de mudança. */
    public function restoreVersion(Request $request, string $organizationId, string $assetId, string $versionId, ServerApi $api): JsonResponse
    {
        return $this->relay($request, $api, 'POST', $this->org($organizationId).'/assets/'.rawurlencode($assetId).'/versions/'.rawurlencode($versionId).'/restore', null, [], false, ComplianceShapes::restorePreview(...));
    }

    public function previewExisting(Request $request, string $organizationId, string $changeId, ServerApi $api): JsonResponse
    {
        return $this->relay($request, $api, 'POST', $this->org($organizationId).'/changes/'.rawurlencode($changeId).'/preview', null, [], false, ComplianceShapes::preview(...));
    }

    /** Solicita a mudança a partir da prévia (estado `requested`: nada chega ao AGENT ainda). */
    public function createChange(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['preview_id' => ['required', 'string', 'max:64'], 'digest' => ['required', 'regex:/^[0-9a-f]{64}$/D'], 'reason' => ['required', 'string', 'min:3', 'max:300']]);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->org($organizationId).'/changes',
            ['preview_id' => $input['preview_id'], 'digest' => $input['digest'], 'reason' => $input['reason']], ['Idempotency-Key' => $input['idempotency_key']], true,
            fn (mixed $json): ?array => ComplianceShapes::pick($json, ['id' => 's', 'asset_id' => 's', 'state' => 's', 'row_version' => 'i']));
    }

    public function change(Request $request, string $organizationId, string $changeId, ServerApi $api): JsonResponse
    {
        return $this->relay($request, $api, 'GET', $this->org($organizationId).'/changes/'.rawurlencode($changeId), null, [], false, ComplianceShapes::change(...));
    }

    /** Confirma (o aceite): o TOTP, quando a organização o exige, vai só no corpo desta chamada ao SERVER. */
    public function confirmChange(Request $request, string $organizationId, string $changeId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['row_version' => ['required', 'integer', 'min:1'], 'digest' => ['required', 'regex:/^[0-9a-f]{64}$/D'], 'reason' => ['required', 'string', 'min:3', 'max:300'],
            'totp_code' => ['nullable', ...self::TOTP], 'current_password' => self::PASSWORD, 'allow_offline' => ['nullable', 'boolean']]);
        $body = $input instanceof JsonResponse ? [] : ['digest' => $input['digest'], 'reason' => $input['reason'], 'allow_offline' => (bool) ($input['allow_offline'] ?? false)]
            + self::proof($input);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->org($organizationId).'/changes/'.rawurlencode($changeId).'/confirm', $body,
            ['Idempotency-Key' => $input['idempotency_key'], 'If-Match' => '"'.$input['row_version'].'"'], true,
            fn (mixed $json): ?array => ComplianceShapes::pick($json, ['id' => 's', 'state' => 's', 'row_version' => 'i', 'authorized_until_unix_seconds' => '?i', 'offline_ok' => '?b']));
    }

    public function cancelChange(Request $request, string $organizationId, string $changeId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['row_version' => ['required', 'integer', 'min:1']], idempotent: false);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->org($organizationId).'/changes/'.rawurlencode($changeId).'/cancel', null,
            ['If-Match' => '"'.$input['row_version'].'"'], true, fn (mixed $json): ?array => ComplianceShapes::pick($json, ['id' => 's', 'state' => 's', 'cancel' => '?s', 'row_version' => 'i']));
    }

    /** Decide uma mudança `uncertain` (só administradores, TOTP sempre). Não há "tentar de novo": nada executa outra vez. */
    public function resolveChange(Request $request, string $organizationId, string $changeId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['row_version' => ['required', 'integer', 'min:1'], 'decision' => ['required', 'in:completed,failed'], 'note' => ['required', 'string', 'min:3', 'max:500'],
            // Resolver é decisão humana SEMPRE com prova fresca: o código, ou a senha atual da conta sem segundo fator (DEC-139).
            'totp_code' => ['required_without:current_password', 'nullable', ...self::TOTP], 'current_password' => ['required_without:totp_code', ...self::PASSWORD]], idempotent: false);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->org($organizationId).'/changes/'.rawurlencode($changeId).'/resolve',
            ['decision' => $input['decision'], 'note' => $input['note']] + self::proof($input), ['If-Match' => '"'.$input['row_version'].'"'], true,
            fn (mixed $json): ?array => ComplianceShapes::pick($json, ['id' => 's', 'state' => 's', 'row_version' => 'i']));
    }

    public function settings(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        return $this->relay($request, $api, 'GET', $this->org($organizationId).'/change-settings', null, [], false, fn (mixed $json): ?array => ComplianceShapes::pick($json, ['totp_required' => 'b', 'row_version' => 'i', 'updated_by' => '?s']));
    }

    /** Ligar a confirmação por TOTP não exige código; desligar exige (decisão do SERVER). */
    public function updateSettings(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['row_version' => ['required', 'integer', 'min:1'], 'totp_required' => ['required', 'boolean'], 'totp_code' => ['nullable', ...self::TOTP], 'current_password' => self::PASSWORD], idempotent: false);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'PUT', $this->org($organizationId).'/change-settings',
            ['totp_required' => (bool) $input['totp_required']] + self::proof($input),
            ['If-Match' => '"'.$input['row_version'].'"'], true, fn (mixed $json): ?array => ComplianceShapes::pick($json, ['totp_required' => 'b', 'row_version' => 'i', 'updated_by' => '?s']));
    }

    /** Bloqueios de ciclo de correção (P-47): lista de quem lê mudanças; liberar é `automation.manage` (administrador da organização, decisão do SERVER). */
    public function cycleBlocks(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['released' => ['nullable', 'in:0,1']], idempotent: false);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'GET', $this->org($organizationId).'/change-cycle-blocks?'.http_build_query(['released' => ($input['released'] ?? '0') === '1' ? 'true' : 'false']),
            null, [], false, fn (mixed $json): ?array => is_array($json) && ($rows = ComplianceShapes::list($json['data'] ?? null, ComplianceShapes::CYCLE_BLOCK)) !== null ? ['blocks' => $rows] : null);
    }

    public function releaseCycleBlock(Request $request, string $organizationId, string $blockId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['row_version' => ['required', 'integer', 'min:1'], 'reason' => ['required', 'string', 'min:3', 'max:300']]);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->org($organizationId).'/change-cycle-blocks/'.rawurlencode($blockId).'/release', ['reason' => $input['reason']],
            ['Idempotency-Key' => $input['idempotency_key'], 'If-Match' => '"'.$input['row_version'].'"'], true, fn (mixed $json): ?array => ComplianceShapes::pick($json, ['id' => 's', 'released' => 'b', 'row_version' => 'i']));
    }

    // ---------------------------------------------------------------- Correção automática (07-T18, P-47)

    private const AUTOMATION_SETTINGS = ['enabled' => 'b', 'offline_write_enabled' => 'b', 'max_valid_for_seconds' => 'i', 'row_version' => 'i', 'updated_by' => '?s'];

    private const AUTOMATION_SCOPE = ['kind' => 's', 'site_id' => '?s', 'tag' => '?s', 'asset_id' => '?s'];

    private const AUTOMATION_RUN = ['outcome' => 's', 'code' => 's', 'change_id' => '?s', 'outside_window' => '?b', 'at_unix_seconds' => 'i'];

    private const AUTOMATION = ['id' => 's', 'revision' => 'i', 'state' => 's', 'policy_id' => 's', 'policy_name' => '?s', 'rule_id' => 's', 'action' => 's', 'policy_revision' => '?i', 'renewal_reason' => '?s', 'scope' => 'a', 'allow_offline' => 'b',
        'authorized_by' => 's', 'authorized_at_unix_seconds' => 'i', 'valid_until_unix_seconds' => 'i', 'inactive_owner' => 'b', 'last_run' => '?a', 'cancelled_changes' => '?i'];

    /** A chave da organização: quem pode ler, ligar e o teto de validade são do SERVER (`write_policy.manage`); o PHP não consulta papel. */
    public function automationSettings(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        return $this->relay($request, $api, 'GET', $this->org($organizationId).'/automation-settings', null, [], false, fn (mixed $json): ?array => ComplianceShapes::pick($json, self::AUTOMATION_SETTINGS));
    }

    /** Ligar exige o TOTP (só no corpo, só ao ligar); desligar não o leva ao SERVER mesmo que o navegador o mande. */
    public function updateAutomationSettings(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['row_version' => ['required', 'integer', 'min:1'], 'enabled' => ['required', 'boolean'], 'totp_code' => ['nullable', ...self::TOTP], 'current_password' => self::PASSWORD], idempotent: false);
        if ($input instanceof JsonResponse) {
            return $input;
        }
        $on = (bool) $input['enabled'];

        return $this->relay($request, $api, 'PUT', $this->org($organizationId).'/automation-settings', ['enabled' => $on] + ($on ? self::proof($input) : []),
            ['If-Match' => '"'.$input['row_version'].'"'], true, fn (mixed $json): ?array => ComplianceShapes::pick($json, self::AUTOMATION_SETTINGS));
    }

    /** Lista de autorizações (`automation.manage`: só o Administrador da organização; os outros e o global recebem 403 do SERVER). */
    public function automationAuthorizations(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['policy' => ['nullable', 'regex:/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D'], 'state' => ['nullable', 'in:active,expired,removed'],
            'cursor' => ['nullable', 'string', 'max:1024'], 'limit' => ['nullable', 'integer', 'between:1,100']], idempotent: false);
        if ($input instanceof JsonResponse) {
            return $input;
        }
        $query = array_filter(['policy' => $input['policy'] ?? null, 'state' => $input['state'] ?? null, 'cursor' => $input['cursor'] ?? null, 'limit' => $input['limit'] ?? null], fn ($v) => $v !== null);

        return $this->relay($request, $api, 'GET', $this->org($organizationId).'/automation-authorizations'.($query === [] ? '' : '?'.http_build_query($query)), null, [], false, function (mixed $json): ?array {
            $rows = is_array($json) ? ComplianceShapes::list($json['data'] ?? null, self::AUTOMATION, fn (array $row): ?array => self::automation($row)) : null;
            $next = is_array($json) ? ($json['next_cursor'] ?? null) : null;

            return $rows === null ? null : ['data' => $rows, 'next_cursor' => is_string($next) && $next !== '' ? $next : null];
        });
    }

    public function automationAuthorization(Request $request, string $organizationId, string $authorizationId, ServerApi $api): JsonResponse
    {
        return $this->relay($request, $api, 'GET', $this->automationPath($organizationId, $authorizationId), null, [], false, self::automation(...));
    }

    public function createAutomationAuthorization(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, $this->automationRules());

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->org($organizationId).'/automation-authorizations', $this->automationBody($input),
            ['Idempotency-Key' => $input['idempotency_key']], true, self::automation(...));
    }

    /** Renovar é a próxima revisão (a validade conta de agora): `If-Match` é a revisão que a tela leu. Nada renova sozinho. */
    public function renewAutomationAuthorization(Request $request, string $organizationId, string $authorizationId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, $this->automationRules() + ['row_version' => ['required', 'integer', 'min:1']], idempotent: false);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'PUT', $this->automationPath($organizationId, $authorizationId), $this->automationBody($input),
            ['If-Match' => '"'.$input['row_version'].'"'], true, self::automation(...));
    }

    /** Revogar é definitivo e cancela só o que o AGENT ainda não recebeu (o SERVER devolve quantas mudanças em `cancelled_changes`). */
    public function revokeAutomationAuthorization(Request $request, string $organizationId, string $authorizationId, ServerApi $api): JsonResponse
    {
        $input = $this->input($request, ['row_version' => ['required', 'integer', 'min:1']], idempotent: false);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'DELETE', $this->automationPath($organizationId, $authorizationId), null,
            ['If-Match' => '"'.$input['row_version'].'"'], true, self::automation(...));
    }

    private function automationPath(string $organizationId, string $authorizationId): string
    {
        return $this->org($organizationId).'/automation-authorizations/'.rawurlencode($authorizationId);
    }

    /** @return array<string,array<int,mixed>> */
    private function automationRules(): array
    {
        $id = ['nullable', 'string', 'regex:/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D'];

        return ['policy_id' => self::ID, 'rule_id' => ['required', 'string', 'regex:/^[a-z][a-z0-9_]{0,31}$/D'], 'allow_offline' => ['required', 'boolean'], 'valid_for_seconds' => ['required', 'integer', 'between:60,604800'],
            'scope' => ['required', 'array'], 'scope.kind' => ['required', 'in:organization,site,tag,asset'], 'scope.site_id' => ['required_if:scope.kind,site', ...$id],
            'scope.tag' => ['required_if:scope.kind,tag', 'nullable', 'string', 'regex:/^[^\x00-\x1F\x7F]{1,64}$/u'], 'scope.asset_id' => ['required_if:scope.kind,asset', ...$id]];
    }

    /**
     * Só o identificador do escopo escolhido segue ao SERVER (o resto do navegador é descartado).
     *
     * @param  array<string,mixed>  $input
     * @return array<string,mixed>
     */
    private function automationBody(array $input): array
    {
        $kind = $input['scope']['kind'];
        $key = ['site' => 'site_id', 'tag' => 'tag', 'asset' => 'asset_id'][$kind] ?? null;

        return ['policy_id' => $input['policy_id'], 'rule_id' => $input['rule_id'], 'scope' => ['kind' => $kind] + ($key === null ? [] : [$key => $input['scope'][$key]]),
            'allow_offline' => (bool) $input['allow_offline'], 'valid_for_seconds' => (int) $input['valid_for_seconds']];
    }

    /** Autorização como o SERVER a devolve; escopo ou última decisão fora da forma tornam a resposta inteira indisponível (nunca meia lista). */
    private static function automation(mixed $row): ?array
    {
        $out = ComplianceShapes::pick($row, self::AUTOMATION);
        if ($out === null) {
            return null;
        }
        $scope = ComplianceShapes::pick($out['scope'], self::AUTOMATION_SCOPE);
        $run = $out['last_run'] === null ? null : ComplianceShapes::pick($out['last_run'], self::AUTOMATION_RUN);
        if ($scope === null || ($out['last_run'] !== null && $run === null)) {
            return null;
        }

        return ['scope' => $scope, 'last_run' => $run] + $out;
    }

    // ---------------------------------------------------------------- Apoio

    /** @return array<string,array<int,mixed>> */
    private function stepRules(): array
    {
        return ['steps.*.action' => ['required', 'string', 'regex:/^[a-z][a-z0-9_]{0,63}$/D'], 'steps.*.params' => ['nullable', 'array', 'max:20'], 'steps.*.params.*' => ['nullable', 'string', 'max:256'],
            'steps.*.rule_id' => ['nullable', 'string', 'regex:/^[a-z][a-z0-9_]{0,31}$/D'], 'steps.*.policy_id' => ['nullable', 'string', 'regex:/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D']];
    }

    /**
     * Passos como o SERVER os espera: `params` só quando há valores (um objeto vazio vira lista vazia no PHP e o SERVER o recusa).
     *
     * @param  list<array<string,mixed>>  $steps
     * @return list<array<string,mixed>>
     */
    private function steps(array $steps): array
    {
        return array_map(function (array $step): array {
            $out = ['action' => $step['action']];
            $params = array_filter((array) ($step['params'] ?? []), fn ($v): bool => is_string($v));
            if ($params !== []) {
                $out['params'] = $params;
            }
            foreach (['rule_id', 'policy_id'] as $key) {
                if (($step[$key] ?? null) !== null) {
                    $out[$key] = $step[$key];
                }
            }

            return $out;
        }, array_values($steps));
    }

    private function policy(string $organizationId, string $policyId): string
    {
        return $this->org($organizationId).'/policies/'.rawurlencode($policyId);
    }

    /**
     * Valida a forma do pedido (e a Idempotency-Key das mutações). Falha vira `refused` 422 `invalid_request`, igual ao SERVER.
     *
     * @param  array<string,array<int,mixed>>  $rules
     * @return array<string,mixed>|JsonResponse
     */
    private function input(Request $request, array $rules, bool $idempotent = true): array|JsonResponse
    {
        $validator = Validator::make($request->all(), $rules + ($idempotent ? ['idempotency_key' => self::idempotencyKeyRules()] : []));
        if ($validator->fails()) {
            return response()->json(['ok' => false, 'state' => 'refused', 'status' => 422, 'code' => 'invalid_request', 'errors' => array_fill_keys(array_map(fn ($k) => preg_replace('/[^a-z0-9_.]/', '_', (string) $k), array_keys($validator->errors()->messages())), 'invalid_value'),
                'retry_after' => null, 'limit' => null], 422, ['Cache-Control' => 'no-store']);
        }

        return $validator->validated();
    }
}
