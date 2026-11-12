<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\RelaysOps;
use App\Services\ServerApi;
use App\Support\ComplianceShapes;
use App\Support\OpsRead;
use App\Support\ToolsShapes;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

/**
 * Descoberta (05-T10): escopos, execuções ("varreduras") e candidatos. O PHP só confere a FORMA e repassa ao SERVER: escopo, grant, faixa, limite, papel e correspondência
 * com o inventário são DECISÕES dele e voltam com o código (a tela mostra o texto do erro do SERVER). O Operador só vê o que o SERVER liberar (lista vazia sem grant).
 * Evidência de candidato é dado da rede: reduzida ao vocabulário conhecido e mostrada como texto. Nenhum segredo existe nestes corpos (só ids de perfis de credencial).
 */
class ToolsDiscoveryController extends Controller
{
    use RelaysOps;

    private const CURSOR = ['nullable', 'string', 'regex:/^[\x21-\x7E]{1,512}$/D'];

    private const CANDIDATE_STATES = 'new,known,ambiguous,ignored,registered';

    // ---------------------------------------------------------------- Escopos

    public function scopes(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['cursor' => self::CURSOR], idempotent: false);
        if ($input instanceof JsonResponse) {
            return $input;
        }

        return $this->relay($request, $api, 'GET', $this->org($organizationId).'/discovery-scopes?'.http_build_query(array_filter(['limit' => 100, 'cursor' => $input['cursor'] ?? null])), null, [], false,
            fn (mixed $json): ?array => $this->page($json, 'scopes', ToolsShapes::scope(...)));
    }

    public function createScope(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, $this->scopeRules());

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->org($organizationId).'/discovery-scopes', $this->scopeBody($input),
            ['Idempotency-Key' => $input['idempotency_key']], true, fn (mixed $json): ?array => ($scope = ToolsShapes::scope($json)) === null ? null : ['scope' => $scope]);
    }

    public function updateScope(Request $request, string $organizationId, string $scopeId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, $this->scopeRules() + ['revision' => ['required', 'integer', 'min:1']]);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'PUT', $this->org($organizationId).'/discovery-scopes/'.rawurlencode($scopeId), $this->scopeBody($input),
            ['Idempotency-Key' => $input['idempotency_key']] + $this->ifMatch($input['revision']), true, fn (mixed $json): ?array => ($scope = ToolsShapes::scope($json)) === null ? null : ['scope' => $scope]);
    }

    public function removeScope(Request $request, string $organizationId, string $scopeId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['revision' => ['required', 'integer', 'min:1']]);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'DELETE', $this->org($organizationId).'/discovery-scopes/'.rawurlencode($scopeId), null,
            ['Idempotency-Key' => $input['idempotency_key']] + $this->ifMatch($input['revision']), true, fn (mixed $json): ?array => ($scope = ToolsShapes::scope($json)) === null ? null : ['scope' => $scope]);
    }

    /** @return array<string,mixed> */
    private function scopeRules(): array
    {
        return ['name' => ['required', 'string', 'min:1', 'max:200'], 'site_id' => self::OPTIONAL_ID, 'agent_id' => ['required', 'string', 'regex:/^[0-9a-f]{32}$/D'],
            'allow' => ['required', 'array', 'min:1', 'max:64'], 'allow.*' => ['string', 'max:64'], 'exclude' => ['nullable', 'array', 'max:256'], 'exclude.*' => ['string', 'max:64'],
            'tcp_ports' => ['nullable', 'array', 'max:16'], 'tcp_ports.*' => ['integer', 'min:1', 'max:65535'],
            'protocols' => ['required', 'array', 'min:1', 'max:5'], 'protocols.*' => ['in:icmp,tcp,ssh_banner,telnet_banner,snmp'],
            'snmp_credentials' => ['nullable', 'array', 'max:3'], 'snmp_credentials.*' => ['string', 'regex:/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D'], 'allow_snmp_v2c' => ['nullable', 'boolean'],
            'window' => ['nullable', 'array'], 'window.days_mask' => ['required_with:window', 'integer', 'min:1', 'max:127'], 'window.start_minute_utc' => ['required_with:window', 'integer', 'min:0', 'max:1439'],
            'window.end_minute_utc' => ['required_with:window', 'integer', 'min:0', 'max:1439'],
            'max_hosts' => ['nullable', 'integer', 'min:1', 'max:4096'], 'rate_hosts_per_second' => ['nullable', 'integer', 'min:1', 'max:50'], 'concurrency' => ['nullable', 'integer', 'min:1', 'max:64'],
            'state' => ['nullable', 'in:enabled,disabled']];
    }

    /** @return array<string,mixed> */
    private function scopeBody(array $input): array
    {
        $body = ['name' => $input['name'], 'site_id' => $input['site_id'] ?? null, 'agent_id' => $input['agent_id'], 'allow' => array_values($input['allow']), 'exclude' => array_values($input['exclude'] ?? []),
            'tcp_ports' => array_values($input['tcp_ports'] ?? []), 'protocols' => array_values($input['protocols']), 'snmp_credentials' => array_values($input['snmp_credentials'] ?? []),
            'allow_snmp_v2c' => (bool) ($input['allow_snmp_v2c'] ?? false), 'window' => $input['window'] ?? null];
        foreach (['max_hosts', 'rate_hosts_per_second', 'concurrency', 'state'] as $key) {
            if (($input[$key] ?? null) !== null) {
                $body[$key] = $input[$key];
            }
        }

        return $body;
    }

    // ---------------------------------------------------------------- Execuções (varreduras)

    public function runs(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['cursor' => self::CURSOR, 'state' => ['nullable', 'in:queued,running,completed,partial,failed,cancelled,expired'], 'scope' => self::OPTIONAL_ID], idempotent: false);
        if ($input instanceof JsonResponse) {
            return $input;
        }

        return $this->relay($request, $api, 'GET', $this->org($organizationId).'/discovery-runs?'.http_build_query(array_filter(['limit' => 20, 'cursor' => $input['cursor'] ?? null, 'state' => $input['state'] ?? null, 'scope' => $input['scope'] ?? null])), null, [], false,
            fn (mixed $json): ?array => $this->page($json, 'runs', ToolsShapes::run(...)));
    }

    /** Pedido de varredura: o SERVER confere grant, faixa dentro do escopo e limites; a resposta (`202`) é o recibo. */
    public function createRun(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['scope_id' => self::ID, 'targets' => ['required', 'array', 'min:1', 'max:64'], 'targets.*' => ['string', 'max:64'],
            'tcp_ports' => ['nullable', 'array', 'max:16'], 'tcp_ports.*' => ['integer', 'min:1', 'max:65535'], 'protocols' => ['nullable', 'array', 'max:5'], 'protocols.*' => ['in:icmp,tcp,ssh_banner,telnet_banner,snmp']]);
        if ($input instanceof JsonResponse) {
            return $input;
        }
        $body = ['scope_id' => $input['scope_id'], 'targets' => array_values($input['targets'])];
        foreach (['tcp_ports', 'protocols'] as $key) {
            if (($input[$key] ?? null) !== null) {
                $body[$key] = array_values($input[$key]);
            }
        }

        return $this->relay($request, $api, 'POST', $this->org($organizationId).'/discovery-runs', $body, ['Idempotency-Key' => $input['idempotency_key']], true,
            fn (mixed $json): ?array => ComplianceShapes::pick($json, ['id' => 's', 'state' => 's', 'wait_reason' => '?s', 'scope_id' => 's', 'scope_revision' => 'i', 'effective_hosts' => 'i', 'authorized_until_unix_seconds' => '?i', 'created_at_unix_seconds' => 'i']));
    }

    public function run(Request $request, string $organizationId, string $runId, ServerApi $api): JsonResponse
    {
        return $this->relay($request, $api, 'GET', $this->org($organizationId).'/discovery-runs/'.rawurlencode($runId), null, [], false, fn (mixed $json): ?array => ($run = ToolsShapes::run($json)) === null ? null : ['run' => $run]);
    }

    public function cancelRun(Request $request, string $organizationId, string $runId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['revision' => ['required', 'integer', 'min:1']], idempotent: false);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->org($organizationId).'/discovery-runs/'.rawurlencode($runId).'/cancel', null,
            $this->ifMatch($input['revision']), true, fn (mixed $json): ?array => ($run = ToolsShapes::run($json)) === null ? null : ['run' => $run]);
    }

    // ---------------------------------------------------------------- Candidatos

    public function candidates(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['cursor' => self::CURSOR, 'state' => ['nullable', 'in:'.self::CANDIDATE_STATES], 'scope' => self::OPTIONAL_ID, 'run' => self::OPTIONAL_ID,
            'network' => ['nullable', 'string', 'regex:/^[0-9.]{7,15}\/[0-9]{1,2}$/D']], idempotent: false);
        if ($input instanceof JsonResponse) {
            return $input;
        }
        $query = array_filter(['limit' => 50, 'cursor' => $input['cursor'] ?? null, 'state' => $input['state'] ?? null, 'scope' => $input['scope'] ?? null, 'network' => $input['network'] ?? null]);
        $path = ($input['run'] ?? null) !== null ? '/discovery-runs/'.rawurlencode($input['run']).'/candidates' : '/discovery-candidates';

        return $this->relay($request, $api, 'GET', $this->org($organizationId).$path.'?'.http_build_query($query), null, [], false, fn (mixed $json): ?array => $this->page($json, 'candidates', ToolsShapes::candidate(...)));
    }

    public function ignore(Request $request, string $organizationId, string $candidateId, ServerApi $api): JsonResponse
    {
        return $this->triage($request, $organizationId, $candidateId, 'ignore', $api);
    }

    public function restore(Request $request, string $organizationId, string $candidateId, ServerApi $api): JsonResponse
    {
        return $this->triage($request, $organizationId, $candidateId, 'restore', $api);
    }

    private function triage(Request $request, string $organizationId, string $candidateId, string $action, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['revision' => ['required', 'integer', 'min:1']]);

        return $input instanceof JsonResponse ? $input : $this->relay($request, $api, 'POST', $this->org($organizationId).'/discovery-candidates/'.rawurlencode($candidateId).'/'.$action, null,
            ['Idempotency-Key' => $input['idempotency_key']] + $this->ifMatch($input['revision']), true, fn (mixed $json): ?array => ($c = ToolsShapes::candidate($json)) === null ? null : ['candidate' => $c]);
    }

    /**
     * Registro no inventário: criar (a faixa/endereço é o do candidato; não é digitável) ou vincular a UM ativo que a correspondência indicou. Ambíguo só com
     * `acknowledge_ambiguity` explícito. O SERVER recalcula a correspondência sob trava e recusa o que a tela eventualmente ofereceu a mais.
     */
    public function register(Request $request, string $organizationId, string $candidateId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['resolution' => ['required', 'in:create,link'], 'asset' => ['nullable', 'array'], 'asset.hostname' => ['required_if:resolution,create', 'nullable', 'string', 'min:1', 'max:253'],
            'asset.display_name' => ['nullable', 'string', 'max:253'], 'asset.site_id' => self::OPTIONAL_ID, 'asset.use_serial' => ['nullable', 'boolean'],
            'asset_id' => ['required_if:resolution,link', 'nullable', 'string', 'regex:/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D'], 'acknowledge_ambiguity' => ['nullable', 'boolean'], 'revision' => ['required', 'integer', 'min:1']]);
        if ($input instanceof JsonResponse) {
            return $input;
        }
        $body = ['resolution' => $input['resolution'], 'acknowledge_ambiguity' => (bool) ($input['acknowledge_ambiguity'] ?? false)];
        if ($input['resolution'] === 'create') {
            $body['asset'] = ['hostname' => $input['asset']['hostname'], 'display_name' => ($input['asset']['display_name'] ?? '') === '' ? null : $input['asset']['display_name'],
                'site_id' => $input['asset']['site_id'] ?? null, 'use_serial' => (bool) ($input['asset']['use_serial'] ?? false)];
        } else {
            $body['asset_id'] = $input['asset_id'];
        }

        return $this->relay($request, $api, 'POST', $this->org($organizationId).'/discovery-candidates/'.rawurlencode($candidateId).'/register', $body,
            ['Idempotency-Key' => $input['idempotency_key']] + $this->ifMatch($input['revision']), true, function (mixed $json): ?array {
                $candidate = is_array($json) ? ToolsShapes::candidate($json['candidate'] ?? null) : null;
                $filled = is_array($json) ? OpsRead::strings($json['filled'] ?? null, 4, 30) : null;
                $head = ComplianceShapes::pick($json, ['asset_id' => 's', 'resolution' => 's']);

                return $candidate === null || $filled === null || $head === null ? null : ['candidate' => $candidate, 'asset_id' => $head['asset_id'], 'resolution' => $head['resolution'], 'filled' => $filled];
            });
    }

    // ---------------------------------------------------------------- Escolhas dos diálogos

    /** Agentes (para o escopo), perfis de credencial (o SERVER lista só ao administrador), sites e ativos (busca) só para os diálogos. */
    public function pickers(Request $request, string $organizationId, ServerApi $api): JsonResponse
    {
        $input = $this->opsInput($request, ['part' => ['required', 'in:agents,credentials,sites,assets'], 'q' => ['nullable', 'string', 'max:128']], idempotent: false);
        if ($input instanceof JsonResponse) {
            return $input;
        }
        [$path, $spec, $key] = match ($input['part']) {
            'agents' => [$this->org($organizationId).'/agents?limit=100', ['id' => 's', 'label' => '?s', 'binding_status' => '?s'], 'agents'],
            'credentials' => [$this->org($organizationId).'/credentials?limit=100', ['id' => 's', 'name' => 's', 'type' => '?s', 'purpose' => '?s', 'state' => '?s'], 'credentials'],
            'sites' => [$this->org($organizationId).'/sites?limit=100', ['id' => 's', 'name' => 's'], 'sites'],
            default => [$this->org($organizationId).'/assets?'.http_build_query(['limit' => 10] + (($input['q'] ?? null) !== null && $input['q'] !== '' ? ['q' => $input['q']] : [])), ['id' => 's', 'hostname' => 's', 'display_name' => '?s', 'management_ip' => '?s'], 'assets'],
        };

        return $this->relay($request, $api, 'GET', $path, null, [], false, function (mixed $json) use ($spec, $key, $input): ?array {
            $rows = is_array($json) ? ComplianceShapes::list($json['data'] ?? null, $spec) : null;
            if ($rows === null) {
                return null;
            }
            if ($input['part'] === 'credentials') {
                // Só perfis de finalidade `discovery` servem a um escopo (o SERVER confere de novo ao gravar).
                $rows = array_values(array_filter($rows, fn (array $row): bool => ($row['purpose'] ?? null) === 'discovery'));
            }

            return [$key => $rows, 'more' => is_string($json['next_cursor'] ?? null) && $json['next_cursor'] !== ''];
        });
    }

    /**
     * @param  callable(mixed):?array<string,mixed>  $shape
     * @return array<string,mixed>|null
     */
    private function page(mixed $json, string $key, callable $shape): ?array
    {
        if (! is_array($json) || ! is_array($json['data'] ?? null) || ! array_is_list($json['data'])) {
            return null;
        }
        $rows = [];
        foreach ($json['data'] as $row) {
            $shaped = $shape($row);
            if ($shaped === null) {
                return null;
            }
            $rows[] = $shaped;
        }

        return [$key => $rows, 'next_cursor' => is_string($json['next_cursor'] ?? null) && $json['next_cursor'] !== '' ? $json['next_cursor'] : null];
    }
}
