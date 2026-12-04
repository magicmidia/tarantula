<?php

namespace App\Support;

use Illuminate\Http\JsonResponse;

/**
 * Escrita offline (04-T7, DEC-020/035): as respostas do SERVER que a tela "Configurações > Escrita" mostra, na forma exata do contrato
 * (`write-policy` e `write-authorizations`). Fora da forma é `null` (a tela diz "indisponível", nunca um valor adivinhado). A WEB só adapta:
 * quem pode, o TOTP/senha, o teto e a revogação são decisão do SERVER (DEC-024/034).
 */
final class WriteAdmin
{
    public const TYPES = ['manual', 'restore', 'remediation'];

    public const MAX_CEILING = 604800;

    public const STATES = ['issued', 'used', 'revoked', 'expired'];

    private const ORIGINS = ['manual', 'approval', 'automatic'];

    private const REVOKED_CODES = ['cancelled', 'change_closed', 'agent_revoked', 'restored'];

    /** @return array{offline_write_enabled:bool,ceilings:array<string,?int>,effective_ceilings:array<string,int>,max_ceiling_seconds:int,row_version:int,updated_by:?string}|null */
    public static function policy(mixed $json): ?array
    {
        if (! is_array($json) || ! is_bool($json['offline_write_enabled'] ?? null) || ! is_array($json['ceilings'] ?? null) || ! is_array($json['effective_ceilings'] ?? null)
            || ! is_int($json['max_ceiling_seconds'] ?? null) || ! is_int($json['row_version'] ?? null) || $json['row_version'] < 1
            || (isset($json['updated_by']) && ! is_string($json['updated_by']))) {
            return null;
        }
        $ceilings = [];
        $effective = [];
        foreach (self::TYPES as $type) {
            $set = $json['ceilings'][$type] ?? null;
            $now = $json['effective_ceilings'][$type] ?? null;
            if (($set !== null && (! is_int($set) || $set < 0 || $set > self::MAX_CEILING)) || ! is_int($now) || $now < 0) {
                return null;
            }
            $ceilings[$type] = $set;
            $effective[$type] = $now;
        }

        return ['offline_write_enabled' => $json['offline_write_enabled'], 'ceilings' => $ceilings, 'effective_ceilings' => $effective,
            'max_ceiling_seconds' => $json['max_ceiling_seconds'], 'row_version' => $json['row_version'], 'updated_by' => $json['updated_by'] ?? null];
    }

    /** @return array<string,mixed>|null */
    public static function authorization(mixed $json): ?array
    {
        if (! is_array($json) || ! is_string($json['id'] ?? null) || preg_match('/^[0-9a-f]{32}$/D', $json['id']) !== 1) {
            return null;
        }
        foreach (['change_id', 'asset_id', 'agent_id', 'authorized_by'] as $text) {
            if (! is_string($json[$text] ?? null)) {
                return null;
            }
        }
        foreach (['issued_at_unix_seconds', 'not_before_unix_seconds', 'valid_until_unix_seconds'] as $time) {
            if (! is_int($json[$time] ?? null)) {
                return null;
            }
        }
        $revokedAt = $json['revoked_at_unix_seconds'] ?? null;
        $code = $json['revoked_code'] ?? null;
        if (! in_array($json['origin'] ?? null, self::ORIGINS, true) || ! in_array($json['action_type'] ?? null, self::TYPES, true) || ! in_array($json['state'] ?? null, self::STATES, true)
            || ! is_bool($json['offline_ok'] ?? null) || ! is_int($json['row_version'] ?? null) || $json['row_version'] < 1
            || ($revokedAt !== null && ! is_int($revokedAt)) || ($code !== null && ! in_array($code, self::REVOKED_CODES, true))) {
            return null;
        }
        $row = [];
        foreach (['id', 'change_id', 'asset_id', 'agent_id', 'origin', 'authorized_by', 'action_type', 'offline_ok', 'state', 'issued_at_unix_seconds', 'not_before_unix_seconds', 'valid_until_unix_seconds', 'row_version'] as $key) {
            $row[$key] = $json[$key];
        }

        return $row + ['revoked_at_unix_seconds' => $revokedAt, 'revoked_code' => $code];
    }

    /**
     * O resultado da revogação: a autorização e o que aconteceu com a mudança (`done`: cancelada; `requested`: cancelamento pedido ao AGENT).
     *
     * @return array<string,mixed>|null
     */
    public static function revoked(mixed $json): ?array
    {
        $row = self::authorization($json);
        $cancel = is_array($json) ? ($json['cancel'] ?? null) : null;

        return $row === null || ! in_array($cancel, ['done', 'requested'], true) ? null : $row + ['cancel' => $cancel];
    }

    /** @param list<string> $fields */
    public static function invalid(array $fields): JsonResponse
    {
        $errors = [];
        foreach ($fields as $field) {
            $errors[preg_replace('/[^a-z0-9_]/', '', (string) $field)] = 'invalid_value';
        }

        return response()->json(['ok' => false, 'state' => 'refused', 'status' => 400, 'code' => 'invalid_request', 'errors' => $errors, 'retry_after' => null, 'limit' => null], 400, ['Cache-Control' => 'no-store']);
    }
}
