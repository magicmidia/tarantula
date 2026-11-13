<?php

namespace App\Support;

use Illuminate\Http\JsonResponse;

/**
 * Administração do terminal (05-T7/T9): as duas respostas do SERVER que as telas de Configurações e do dispositivo mostram, na forma exata do
 * contrato (`terminal-settings` e `terminal-credentials`). Fora da forma é `null` (a tela mostra "indisponível", nunca um valor adivinhado).
 * A WEB só adapta: quem pode, o TOTP, a revisão presa ao perfil e a disjunção com a coleta são decisão do SERVER (DEC-034).
 */
final class TerminalAdmin
{
    public const KINDS = ['ssh_password', 'ssh_key', 'telnet_password'];

    /** @return array{telnet_enabled:bool,recording_enabled:bool,idle_seconds:int,max_seconds:int,revision:int,recording_available:bool}|null */
    public static function settings(mixed $json): ?array
    {
        if (! is_array($json) || ! is_bool($json['telnet_enabled'] ?? null) || ! is_bool($json['recording_enabled'] ?? null) || ! is_bool($json['recording_available'] ?? null)
            || ! is_int($json['idle_seconds'] ?? null) || $json['idle_seconds'] < 60 || $json['idle_seconds'] > 600
            || ! is_int($json['max_seconds'] ?? null) || $json['max_seconds'] < 300 || $json['max_seconds'] > 14400
            || ! is_int($json['revision'] ?? null) || $json['revision'] < 1) {
            return null;
        }

        return ['telnet_enabled' => $json['telnet_enabled'], 'recording_enabled' => $json['recording_enabled'], 'idle_seconds' => $json['idle_seconds'],
            'max_seconds' => $json['max_seconds'], 'revision' => $json['revision'], 'recording_available' => $json['recording_available']];
    }

    /**
     * As credenciais de leitura declaradas de um ativo (até 2) e a revisão da lista. Só metadados: o SERVER nunca devolve segredo.
     *
     * @return array{credentials:list<array<string,mixed>>,revision:int}|null
     */
    public static function credentials(mixed $json): ?array
    {
        if (! is_array($json) || ! is_array($json['credentials'] ?? null) || count($json['credentials']) > 2 || ! is_int($json['revision'] ?? null) || $json['revision'] < 1) {
            return null;
        }
        $rows = [];
        foreach ($json['credentials'] as $row) {
            if (! is_array($row) || ! is_string($row['credential_id'] ?? null) || preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D', $row['credential_id']) !== 1
                || ! is_string($row['name'] ?? null) || ! in_array($row['kind'] ?? null, self::KINDS, true) || ! is_int($row['priority'] ?? null)
                || ! is_string($row['declared_by'] ?? null) || ! is_int($row['declared_at_unix_seconds'] ?? null)) {
                return null;
            }
            $rows[] = ['credential_id' => $row['credential_id'], 'name' => $row['name'], 'kind' => $row['kind'], 'priority' => $row['priority'],
                'declared_by' => $row['declared_by'], 'declared_at_unix_seconds' => $row['declared_at_unix_seconds']];
        }

        return ['credentials' => $rows, 'revision' => $json['revision']];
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
