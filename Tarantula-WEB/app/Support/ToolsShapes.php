<?php

namespace App\Support;

/**
 * Forma esperada das respostas de Ferramentas (descoberta e verificador de portas; 05-T10; admin.openapi.yaml). Resposta fora da forma vira `null`
 * ("indisponível"); só os campos conhecidos chegam ao navegador. A evidência de candidato vem da REDE: dado, nunca instrução. Passa só o vocabulário
 * conhecido, com tamanho limitado (a tela a renderiza como texto, nunca como HTML). Credencial/segredo não existe nestes corpos (o SERVER só dá ids).
 */
final class ToolsShapes
{
    public const SCOPE = ['id' => 's', 'revision' => 'i', 'state' => 's', 'name' => 's', 'site_id' => '?s', 'agent_id' => 's', 'allow' => 'a', 'exclude' => 'a', 'tcp_ports' => 'a', 'protocols' => 'a',
        'snmp_credentials' => 'a', 'allow_snmp_v2c' => 'b', 'window' => '?a', 'max_hosts' => 'i', 'rate_hosts_per_second' => 'i', 'concurrency' => 'i', 'updated_at_unix_seconds' => '?i'];

    public const RUN = ['id' => 's', 'scope_id' => 's', 'scope_revision' => 'i', 'scope_name' => '?s', 'state' => 's', 'wait_reason' => '?s', 'progress' => 'i', 'cancel_requested' => 'b', 'targets' => 'a',
        'tcp_ports' => 'a', 'protocols' => 'a', 'effective_hosts' => 'i', 'summary' => 'a', 'failure_code' => '?s', 'stopped_reason' => '?s', 'created_at_unix_seconds' => 'i',
        'started_at_unix_seconds' => '?i', 'finished_at_unix_seconds' => '?i', 'authorized_until_unix_seconds' => '?i', 'revision' => 'i'];

    public const CHECK = ['id' => 's', 'mode' => 's', 'scope_id' => 's', 'asset_id' => '?s', 'ip' => 's', 'ports' => 'a', 'state' => 's', 'wait_reason' => '?s', 'failure_code' => '?s', 'results' => 'a',
        'created_at_unix_seconds' => 'i', 'started_at_unix_seconds' => '?i', 'finished_at_unix_seconds' => '?i', 'authorized_until_unix_seconds' => '?i', 'revision' => 'i'];

    public const CANDIDATE = ['id' => 's', 'ip' => 's', 'scope_id' => 's', 'site_id' => '?s', 'state' => 's', 'match_kind' => '?s', 'matched_asset_ids' => 'a', 'registered_asset_id' => '?s',
        'registered_resolution' => '?s', 'first_seen_at_unix_seconds' => 'i', 'last_seen_at_unix_seconds' => 'i', 'seen_count' => 'i', 'evidence' => 'a', 'identity_changed_at_unix_seconds' => '?i', 'revision' => 'i'];

    private const TEXT_MAX = 600;

    /** @return array<string,mixed>|null */
    public static function scope(mixed $row): ?array
    {
        $scope = ComplianceShapes::pick($row, self::SCOPE);
        if ($scope === null) {
            return null;
        }
        $lists = [OpsRead::strings($scope['allow'], 64, 40), OpsRead::strings($scope['exclude'], 256, 40), OpsRead::strings($scope['protocols'], 5, 20), OpsRead::strings($scope['snmp_credentials'], 3, 64)];
        $ports = self::ints($scope['tcp_ports'], 16);
        if (in_array(null, $lists, true) || $ports === null) {
            return null;
        }
        [$scope['allow'], $scope['exclude'], $scope['protocols'], $scope['snmp_credentials']] = $lists;
        $scope['tcp_ports'] = $ports;
        $window = $scope['window'];
        $scope['window'] = is_array($window) ? ComplianceShapes::pick($window, ['days_mask' => 'i', 'start_minute_utc' => 'i', 'end_minute_utc' => 'i']) : null;

        return $scope;
    }

    /** @return array<string,mixed>|null */
    public static function run(mixed $row): ?array
    {
        $run = ComplianceShapes::pick($row, self::RUN);
        if ($run === null) {
            return null;
        }
        $targets = OpsRead::strings($run['targets'], 64, 40);
        $ports = self::ints($run['tcp_ports'], 16);
        $protocols = OpsRead::strings($run['protocols'], 5, 20);
        if ($targets === null || $ports === null || $protocols === null) {
            return null;
        }
        $summary = [];
        foreach (['received_hosts', 'batches', 'sanitized_fields', 'probed', 'alive', 'icmp_unavailable', 'refused', 'rejected_batches'] as $key) {
            $value = $run['summary'][$key] ?? null;
            if (is_int($value)) {
                $summary[$key] = $value;
            }
        }

        return ['targets' => $targets, 'tcp_ports' => $ports, 'protocols' => $protocols, 'summary' => $summary] + $run;
    }

    /** @return array<string,mixed>|null */
    public static function check(mixed $row): ?array
    {
        $check = ComplianceShapes::pick($row, self::CHECK);
        if ($check === null) {
            return null;
        }
        $ports = self::ints($check['ports'], 16);
        $results = ComplianceShapes::list($check['results'], ['port' => 'i', 'state' => 's', 'latency_ms' => '?i']);
        if ($ports === null || $results === null || count($results) > 16) {
            return null;
        }

        return ['ports' => $ports, 'results' => $results] + $check;
    }

    /** @return array<string,mixed>|null */
    public static function candidate(mixed $row): ?array
    {
        $candidate = ComplianceShapes::pick($row, self::CANDIDATE);
        if ($candidate === null) {
            return null;
        }
        $matched = OpsRead::strings($candidate['matched_asset_ids'], 50);
        if ($matched === null) {
            return null;
        }

        return ['matched_asset_ids' => $matched, 'evidence' => self::evidence($candidate['evidence'])] + $candidate;
    }

    /**
     * Evidência da rede: vocabulário fechado, textos de tamanho limitado (a tela os mostra como texto). Qualquer outra chave é descartada.
     *
     * @return array<string,mixed>
     */
    public static function evidence(mixed $raw): array
    {
        $raw = is_array($raw) ? $raw : [];
        $out = [];
        foreach (['ip', 'via', 'ssh_banner', 'telnet_banner', 'mac', 'mac_source', 'oui_vendor'] as $key) {
            if (is_string($raw[$key] ?? null)) {
                $out[$key] = mb_substr($raw[$key], 0, self::TEXT_MAX);
            }
        }
        if (is_int($raw['latency_ms'] ?? null)) {
            $out['latency_ms'] = $raw['latency_ms'];
        }
        $ports = self::ints($raw['ports'] ?? [], 16);
        if ($ports !== null && $ports !== []) {
            $out['ports'] = $ports;
        }
        $snmp = [];
        foreach (['sys_object_id', 'sys_descr', 'sys_name', 'serial', 'chassis_id'] as $key) {
            if (is_string($raw['snmp'][$key] ?? null)) {
                $snmp[$key] = mb_substr($raw['snmp'][$key], 0, self::TEXT_MAX);
            }
        }
        if ($snmp !== []) {
            $out['snmp'] = $snmp;
        }

        return $out;
    }

    /** @return list<int>|null */
    private static function ints(mixed $value, int $max): ?array
    {
        if (! is_array($value) || ! array_is_list($value) || count($value) > $max) {
            return null;
        }
        foreach ($value as $item) {
            if (! is_int($item)) {
                return null;
            }
        }

        return $value;
    }
}
