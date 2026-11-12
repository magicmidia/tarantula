<?php

namespace App\Support;

/**
 * Forma esperada das respostas de Topologia (05-T6/T10; admin.openapi.yaml). A WEB só adapta: resposta fora da forma vira `null` e a tela mostra
 * "indisponível" (nunca grafo vazio no lugar de falha); só os campos conhecidos chegam ao navegador (nenhum campo extra do SERVER vaza). Nome de
 * equipamento, porta e nota são DADO: a tela os renderiza como texto. Reutiliza {@see ComplianceShapes} (tipos: s texto, i inteiro, b booleano, n número, a lista).
 */
final class TopologyShapes
{
    public const END = ['node_id' => 's', 'port' => 's', 'name' => '?s', 'kind' => 's', 'asset_id' => '?s'];

    public const LINK = ['id' => 's', 'a' => 'a', 'b' => 'a', 'source' => 's', 'protocol' => '?s', 'confidence' => 's', 'state' => 's', 'stale' => 'b',
        'first_observed_at_unix_seconds' => '?i', 'last_observed_at_unix_seconds' => '?i', 'observed_by_a_unix_seconds' => '?i', 'observed_by_b_unix_seconds' => '?i', 'note' => '?s', 'revision' => 'i'];

    public const OBSERVATION = ['reporter_asset_id' => 's', 'source' => 's', 'complete' => 'b', 'local_port' => 's', 'remote_port' => 's', 'remote_chassis_id' => '?s',
        'remote_mgmt_address' => '?s', 'observed_at_unix_seconds' => 'i'];

    public const NODE = ['id' => 's', 'kind' => 's', 'asset_id' => '?s', 'name' => '?s', 'site_id' => '?s', 'chassis_id' => '?s', 'mgmt_address' => '?s', 'bound_asset_id' => '?s',
        'suggested_asset_id' => '?s', 'bound_by' => '?s', 'unbound' => 'b', 'last_seen_at_unix_seconds' => 'i'];

    public const CLUSTER = ['site_id' => '?s', 'managed_nodes' => 'i', 'unmanaged_nodes' => 'i'];

    /** @return array<string,mixed>|null */
    public static function link(mixed $row, bool $detail = false): ?array
    {
        $link = ComplianceShapes::pick($row, self::LINK);
        if ($link === null) {
            return null;
        }
        $link['a'] = ComplianceShapes::pick($link['a'], self::END);
        $link['b'] = ComplianceShapes::pick($link['b'], self::END);
        if ($link['a'] === null || $link['b'] === null) {
            return null;
        }
        if ($detail) {
            $observations = ComplianceShapes::list(is_array($row) ? ($row['observations'] ?? null) : null, self::OBSERVATION);
            if ($observations === null) {
                return null;
            }
            $link['observations'] = $observations;
        }

        return $link;
    }

    /** @return list<array<string,mixed>>|null */
    public static function links(mixed $rows, bool $detail = false): ?array
    {
        if (! is_array($rows) || ! array_is_list($rows)) {
            return null;
        }
        $out = [];
        foreach ($rows as $row) {
            $link = self::link($row, $detail);
            if ($link === null) {
                return null;
            }
            $out[] = $link;
        }

        return $out;
    }

    /** @return array<string,mixed>|null */
    public static function graph(mixed $json): ?array
    {
        $graph = ComplianceShapes::pick($json, ['grouped' => 'b', 'node_count' => 'i', 'link_count' => 'i', 'truncated' => 'b', 'omitted_nodes' => 'i', 'omitted_links' => 'i',
            'generated_at_unix_seconds' => 'i', 'latest_observation_at_unix_seconds' => '?i', 'stale_after_seconds' => '?i']);
        if ($graph === null || ! is_array($json)) {
            return null;
        }
        $nodes = ComplianceShapes::list($json['nodes'] ?? null, self::NODE);
        $links = self::links($json['links'] ?? null);
        $clusters = ComplianceShapes::list($json['clusters'] ?? null, self::CLUSTER);
        if ($nodes === null || $links === null || $clusters === null) {
            return null;
        }

        // `stale_after_seconds` só alimenta o aviso "dados atrasados": ausente (null), a tela não o mostra (nenhum limite é inventado aqui).
        return ['nodes' => $nodes, 'links' => $links, 'clusters' => $clusters] + $graph;
    }
}
