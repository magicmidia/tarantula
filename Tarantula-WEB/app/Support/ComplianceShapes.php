<?php

namespace App\Support;

/**
 * Forma esperada das respostas de Conformidade (04-T13; admin.openapi.yaml). Resposta do SERVER fora da forma vira `null` e a tela
 * mostra "indisponível": nunca uma lista vazia nem um zero fictício no lugar da falha. Só os campos conhecidos passam adiante.
 * Tipos: s texto, i inteiro, b booleano, n número, a lista/objeto; prefixo `?` aceita `null` ou ausência.
 */
final class ComplianceShapes
{
    private const OUTCOMES = ['compliant', 'violation', 'not_applicable', 'insufficient_data', 'error'];

    /**
     * @param  array<string,string>  $spec
     * @return array<string,mixed>|null
     */
    public static function pick(mixed $row, array $spec): ?array
    {
        if (! is_array($row)) {
            return null;
        }
        $out = [];
        foreach ($spec as $key => $type) {
            $value = $row[$key] ?? null;
            $nullable = str_starts_with($type, '?');
            $kind = ltrim($type, '?');
            if ($value === null) {
                if (! $nullable) {
                    return null;
                }
                $out[$key] = null;

                continue;
            }
            $ok = match ($kind) {
                's' => is_string($value), 'i' => is_int($value), 'b' => is_bool($value), 'n' => is_int($value) || is_float($value), 'a' => is_array($value), default => false,
            };
            if (! $ok) {
                return null;
            }
            $out[$key] = $value;
        }

        return $out;
    }

    /**
     * @param  array<string,string>  $spec
     * @return list<array<string,mixed>>|null
     */
    public static function list(mixed $rows, array $spec, ?callable $each = null): ?array
    {
        if (! is_array($rows) || ! array_is_list($rows)) {
            return null;
        }
        $out = [];
        foreach ($rows as $row) {
            $shaped = self::pick($row, $spec);
            if ($shaped !== null && $each !== null) {
                $shaped = $each($shaped, $row);
            }
            if ($shaped === null) {
                return null;
            }
            $out[] = $shaped;
        }

        return $out;
    }

    public const POLICY_ITEM = ['id' => 's', 'name' => 's', 'status' => 's', 'mode' => 's', 'rule_count' => 'i', 'current_revision' => '?i', 'has_draft' => 'b',
        'created_at_unix_seconds' => '?i', 'updated_at_unix_seconds' => '?i'];

    public const REVISION = ['revision' => 'i', 'status' => 's', 'row_version' => '?i', 'mode' => 's', 'rule_count' => 'i', 'author_id' => '?s',
        'updated_at_unix_seconds' => '?i', 'published_by' => '?s', 'published_at_unix_seconds' => '?i', 'document' => '?a'];

    /** @return array<string,mixed>|null */
    public static function policy(mixed $row): ?array
    {
        $p = self::pick($row, ['id' => 's', 'name' => 's', 'status' => 's', 'mode' => 's', 'rule_count' => 'i', 'current_revision' => '?i', 'current' => '?a', 'draft' => '?a',
            'created_by' => '?s', 'created_at_unix_seconds' => '?i', 'retired_at_unix_seconds' => '?i', 'retired_by' => '?s']);
        if ($p === null) {
            return null;
        }
        foreach (['current', 'draft'] as $key) {
            if ($p[$key] !== null) {
                $p[$key] = self::pick($p[$key], self::REVISION);
                if ($p[$key] === null) {
                    return null;
                }
            }
        }

        return $p;
    }

    public const COUNTS = ['compliant' => 'i', 'violation' => 'i', 'not_applicable' => 'i', 'insufficient_data' => 'i', 'error' => 'i', 'percent_compliant' => '?n'];

    /** @return array<string,mixed>|null */
    public static function summary(mixed $row): ?array
    {
        $s = self::pick($row, ['time_zone' => 's', 'totals' => 'a', 'by_severity' => 'a', 'by_policy' => 'a', 'trend' => '?a']);
        if ($s === null) {
            return null;
        }
        $s['totals'] = self::pick($s['totals'], self::COUNTS);
        $s['by_policy'] = self::list($s['by_policy'], self::COUNTS + ['policy_id' => 's', 'name' => 's']);
        $s['by_site'] = self::list($row['by_site'] ?? null, self::COUNTS + ['site_id' => '?s']);
        $s['trend'] = $s['trend'] === null ? null : self::list($s['trend'], self::COUNTS + ['day' => 's']);
        $severity = [];
        foreach ($s['by_severity'] as $key => $counts) {
            $shaped = is_string($key) ? self::pick($counts, self::COUNTS) : null;
            if ($shaped === null) {
                return null;
            }
            $severity[$key] = $shaped;
        }
        $s['by_severity'] = $severity;

        $trendBroken = ($row['trend'] ?? null) !== null && $s['trend'] === null;

        return $s['totals'] === null || $s['by_policy'] === null || $s['by_site'] === null || $trendBroken ? null : $s;
    }

    /** Evidência sanitizada: código + parâmetros e até 20 linhas já sanitizadas pelo SERVER; texto sempre por interpolação. @return array<string,mixed>|null */
    public static function evidence(mixed $row): ?array
    {
        $e = self::pick($row, ['explanation' => 'a', 'lines' => 'a', 'omitted' => 'i', 'redacted' => 'i']);
        $explanation = $e === null ? null : self::pick($e['explanation'], ['code' => 's', 'params' => '?a']);
        $lines = $e === null ? null : self::list($e['lines'], ['line_no' => 'i', 'text' => 's']);
        if ($e === null || $explanation === null || $lines === null) {
            return null;
        }

        return ['explanation' => ['code' => $explanation['code'], 'params' => self::scalars($explanation['params'])], 'lines' => array_slice($lines, 0, 20), 'omitted' => $e['omitted'], 'redacted' => $e['redacted']];
    }

    /** Parâmetros da explicação: só escalares (nada aninhado vira texto de equipamento solto). @return array<string,string|int|bool> */
    private static function scalars(mixed $params): array
    {
        $out = [];
        foreach (is_array($params) ? $params : [] as $key => $value) {
            if (is_string($key) && (is_string($value) || is_int($value) || is_bool($value))) {
                $out[$key] = $value;
            }
        }

        return $out;
    }

    /** Resultado de (política, regra) de um ativo ou (ativo, regra) de uma política: a mesma forma com os campos de cada um. @return array<string,mixed>|null */
    public static function result(mixed $row, array $spec): ?array
    {
        $r = self::pick($row, $spec + ['outcome' => 's', 'severity' => 's', 'reason' => '?s', 'evidence' => 'a']);
        if ($r === null || ! in_array($r['outcome'], self::OUTCOMES, true)) {
            return null;
        }
        $r['evidence'] = self::evidence($r['evidence']);

        return $r['evidence'] === null ? null : $r;
    }

    public const ASSET_RESULT = ['policy_id' => 's', 'policy_name' => 's', 'policy_status' => 's', 'policy_revision' => 'i', 'rule_id' => 's',
        'since_unix_seconds' => '?i', 'last_evaluated_at_unix_seconds' => '?i', 'config_version_id' => '?s'];

    public const POLICY_RESULT = ['asset_id' => 's', 'hostname' => '?s', 'rule_id' => 's', 'policy_revision' => 'i', 'since_unix_seconds' => '?i', 'config_version_id' => '?s'];

    public const EXCEPTION = ['id' => 's', 'policy_id' => 's', 'rule_id' => '?s', 'asset_id' => 's', 'reason' => 's', 'valid_until_unix_seconds' => 'i', 'state' => 's',
        'created_by' => '?s', 'created_at_unix_seconds' => '?i', 'revoked_at_unix_seconds' => '?i', 'revoked_by' => '?s'];

    public const CHANGE = ['id' => 'i', 'asset_id' => 's', 'hostname' => '?s', 'policy_id' => 's', 'policy_name' => 's', 'rule_id' => 's', 'from_outcome' => '?s', 'to_outcome' => 's',
        'severity' => 's', 'reason' => '?s', 'policy_revision' => 'i', 'config_version_id' => '?s', 'at_unix_seconds' => 'i'];

    /** @return array<string,mixed>|null */
    public static function simulation(mixed $row): ?array
    {
        $s = self::pick($row, ['id' => 's', 'policy_id' => 's', 'source' => 's', 'source_revision' => 'i', 'status' => 's', 'error_code' => '?s', 'cancel_requested' => 'b',
            'assets_in_scope' => 'i', 'assets_evaluated' => 'i', 'assets_errored' => 'i', 'assets_covered_elsewhere' => 'i', 'rules' => 'a', 'parse_errors' => 'a',
            'created_at_unix_seconds' => '?i', 'expires_at_unix_seconds' => '?i', 'finished_at_unix_seconds' => '?i']);
        if ($s === null) {
            return null;
        }
        $s['rules'] = self::list($s['rules'], ['rule_id' => 's', 'counts' => 'a', 'affected' => 'i', 'kept' => 'i', 'truncated' => 'b'], function (array $rule): ?array {
            $rule['counts'] = self::pick($rule['counts'], ['compliant' => 'i', 'violation' => 'i', 'not_applicable' => 'i', 'insufficient_data' => 'i', 'error' => 'i']);

            return $rule['counts'] === null ? null : $rule;
        });
        $s['parse_errors'] = self::list($s['parse_errors'], ['pointer' => 's', 'code' => 's']);

        return $s['rules'] === null || $s['parse_errors'] === null ? null : $s;
    }

    /** @return array<string,mixed>|null */
    public static function candidates(mixed $row): ?array
    {
        $c = self::pick($row, ['candidates' => 'a', 'omitted' => 'i', 'skipped_sensitive' => 'i', 'skipped_volatile' => 'i', 'skipped_invalid' => 'i', 'asset_id' => 's']);
        $items = $c === null ? null : self::list($c['candidates'], ['line' => 'i', 'rule' => 'a']);
        if ($c === null || $items === null) {
            return null;
        }
        // O candidato nunca chega marcado: quem escolhe é a pessoa, depois de revisar.
        $c['candidates'] = array_map(fn (array $item): array => ['line' => $item['line'], 'rule' => $item['rule'], 'selected' => false], $items);

        return $c;
    }

    public const CYCLE_BLOCK = ['id' => 's', 'asset_id' => 's', 'policy_id' => 's', 'rule_id' => 's', 'blocked_at_unix_seconds' => 'i', 'released_by' => '?s', 'released_at_unix_seconds' => '?i', 'release_reason' => '?s', 'row_version' => 'i'];

    /** @return array<string,mixed>|null */
    public static function change(mixed $row): ?array
    {
        $c = self::pick($row, ['id' => 's', 'asset_id' => 's', 'origin' => 's', 'state' => 's', 'row_version' => 'i', 'requested_by' => '?s', 'authorized_by' => '?s', 'code' => '?s',
            'closed_code' => '?s', 'action_type' => '?s', 'reason' => '?s', 'offline_ok' => '?b', 'partial_effect' => '?b', 'reconciled' => '?b', 'steps_count' => 'i',
            'authorized_until_unix_seconds' => '?i', 'started_at_unix_seconds' => '?i', 'cancel_requested_at_unix_seconds' => '?i', 'created_at_unix_seconds' => '?i',
            'steps' => '?a', 'events' => '?a']);
        if ($c === null) {
            return null;
        }
        $c['steps'] = is_array($c['steps']) ? array_slice($c['steps'], 0, 20) : [];
        $c['events'] = is_array($c['events']) ? array_slice($c['events'], 0, 100) : [];

        return $c;
    }

    /**
     * A prévia de uma restauração: a prévia comum e o que a restauração contém (o que cada passo muda e o que o modelo não expressa, que nunca é enviado).
     *
     * @return array<string,mixed>|null
     */
    public static function restorePreview(mixed $row): ?array
    {
        $p = self::preview($row);
        $r = is_array($row) ? self::pick($row['restore'] ?? null, ['version_id' => 's', 'predicted' => 'a', 'not_restorable' => 'a', 'not_restorable_total' => 'i']) : null;
        if ($p === null || $r === null) {
            return null;
        }
        $r['predicted'] = array_slice($r['predicted'], 0, 20);
        $r['not_restorable'] = array_slice($r['not_restorable'], 0, 100);

        return $p + ['restore' => $r];
    }

    /** @return array<string,mixed>|null */
    public static function preview(mixed $row): ?array
    {
        $p = self::pick($row, ['asset_id' => 's', 'steps' => 'a', 'preconditions' => '?a', 'transport' => '?s', 'max_duration_ms' => '?i', 'blocked' => 'a', 'preview' => '?a']);
        if ($p === null) {
            return null;
        }
        $blocked = array_values(array_filter($p['blocked'], fn ($code): bool => is_string($code) && preg_match('/^[a-z0-9_]{1,64}$/D', $code) === 1));
        $ref = $p['preview'] === null ? null : self::pick($p['preview'], ['id' => 's', 'digest' => 's', 'expires_at_unix_seconds' => 'i']);
        if (count($blocked) !== count($p['blocked']) || ($p['preview'] !== null && ($ref === null || preg_match('/^[0-9a-f]{64}$/D', $ref['digest']) !== 1))) {
            return null;
        }
        // Prévia bloqueada não se confirma: sem `preview` mesmo que o SERVER mandasse um.
        $p['preview'] = $blocked === [] ? $ref : null;
        $p['blocked'] = $blocked;
        $p['preconditions'] = is_array($p['preconditions']) ? array_slice($p['preconditions'], 0, 50) : [];
        $p['steps'] = array_slice($p['steps'], 0, 20);

        return $p;
    }
}
