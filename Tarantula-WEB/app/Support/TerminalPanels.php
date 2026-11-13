<?php

namespace App\Support;

use App\Services\ServerApi;
use Illuminate\Http\Client\Response;

/**
 * Aba Terminal do detalhe do dispositivo (05-T9): disponibilidade e sessões recentes DESTE dispositivo, lidas do SERVER (05-T7). A WEB só
 * adapta: quem pode abrir, o grant, a credencial de leitura, o AGENT e o motivo da indisponibilidade são decisão do SERVER (DEC-034), e a
 * disponibilidade é informação para a tela, nunca autorização (a abertura recalcula tudo). Cada leitura vira um estado que a tela mostra
 * (`unavailable` nunca se disfarça de vazio). Nada aqui toca o ticket nem o WebSocket: o PHP não os vê (05-T9, "Regras de fronteira").
 */
final class TerminalPanels
{
    public const TABS = ['terminal'];

    public const REASONS = ['no_permission', 'not_eligible', 'asset_not_served', 'agent_offline', 'agent_outdated', 'telnet_not_allowed', 'no_read_credential', 'host_key_unapproved'];

    private const STATES = ['pending', 'connecting', 'active', 'closed', 'refused', 'expired'];

    private const SESSION_ID = '/^[0-9a-f]{32}$/D';

    /** Sessões por página da lista do dispositivo (a lista completa é do administrador, pela API/CLI). */
    private const PAGE = 10;

    private bool $unauthorized = false;

    public function __construct(private ServerApi $api, private string $token, private string $orgBase, private string $assetId) {}

    /** O SERVER respondeu 401: a sessão acabou e o controlador descarta a da WEB. */
    public function unauthorized(): bool
    {
        return $this->unauthorized;
    }

    /**
     * `readCredentials`: as credenciais de leitura declaradas (só quem tem `credential.manage` as lê; para os demais o SERVER responde 403 e a tela
     * esconde o painel: é UX, a decisão continua do SERVER).
     *
     * @return array{availability: array{state:string,data:?array<string,mixed>}, sessions: array{state:string,data:list<array<string,mixed>>,nextCursor:?string}, readCredentials: array{state:string,data:list<array<string,mixed>>,revision:?int}}
     */
    public function props(?string $cursor): array
    {
        $asset = $this->orgBase.'/assets/'.rawurlencode($this->assetId);
        $query = ['asset' => $this->assetId, 'limit' => self::PAGE] + ($cursor === null ? [] : ['cursor' => $cursor]);
        try {
            $done = $this->api->getMany($this->token, ['a' => $asset.'/terminal-availability', 's' => $this->orgBase.'/terminal-sessions?'.http_build_query($query), 'c' => $asset.'/terminal-credentials']);
        } catch (\Throwable) {
            $done = [];
        }
        $availability = $done['a'] ?? null;
        $sessions = $done['s'] ?? null;
        $credentials = $done['c'] ?? null;
        foreach ([$availability, $sessions, $credentials] as $response) {
            if ($response instanceof Response && $response->unauthorized()) {
                $this->unauthorized = true;
            }
        }

        return ['availability' => $this->availability($availability), 'sessions' => $this->sessions($sessions), 'readCredentials' => $this->readCredentials($credentials)];
    }

    /** @return array{state:string,data:list<array<string,mixed>>,revision:?int} */
    private function readCredentials(mixed $response): array
    {
        if (! $response instanceof Response) {
            return ['state' => 'unavailable', 'data' => [], 'revision' => null];
        }
        if ($response->status() === 403 || $response->status() === 404) {
            return ['state' => $response->status() === 403 ? 'forbidden' : 'not_found', 'data' => [], 'revision' => null];
        }
        $shaped = $response->successful() ? TerminalAdmin::credentials($response->json()) : null;

        return $shaped === null ? ['state' => 'unavailable', 'data' => [], 'revision' => null] : ['state' => 'ready', 'data' => $shaped['credentials'], 'revision' => $shaped['revision']];
    }

    /** @return array{state:string,data:?array<string,mixed>} */
    private function availability(mixed $response): array
    {
        if (! $response instanceof Response) {
            return ['state' => 'unavailable', 'data' => null];
        }
        if ($response->status() === 403 || $response->status() === 404) {
            return ['state' => $response->status() === 403 ? 'forbidden' : 'not_found', 'data' => null];
        }
        $json = $response->successful() ? $response->json() : null;
        $read = is_array($json) ? ($json['read'] ?? null) : null;
        if (! is_array($json) || ! is_bool($json['agent_online'] ?? null) || ! is_bool($json['telnet_available'] ?? null) || ! is_array($read) || ! is_bool($read['available'] ?? null)) {
            return ['state' => 'unavailable', 'data' => null];
        }
        $reason = $read['reason'] ?? null;

        return ['state' => 'ready', 'data' => [
            'agentOnline' => $json['agent_online'], 'telnetAvailable' => $json['telnet_available'], 'readAvailable' => $read['available'],
            // Código fora da lista fechada vira `null` (a tela mostra o texto genérico); nunca texto do SERVER.
            'readReason' => is_string($reason) && in_array($reason, self::REASONS, true) ? $reason : null,
        ]];
    }

    /** @return array{state:string,data:list<array<string,mixed>>,nextCursor:?string} */
    private function sessions(mixed $response): array
    {
        $page = ServerPage::from($response);
        $rows = [];
        foreach ($page['data'] as $row) {
            if ($shaped = self::session($row)) {
                $rows[] = $shaped;
            } else {
                // Uma linha fora do contrato invalida a lista inteira: nunca uma lista parcial dada como completa.
                return ['state' => 'unavailable', 'data' => [], 'nextCursor' => null];
            }
        }

        return ['state' => $page['state'], 'data' => $rows, 'nextCursor' => $page['nextCursor']];
    }

    /** A sessão como a tela a recebe (só metadados e contagens: o SERVER nunca entrega bytes nem credencial aqui); `null` se fora da forma. */
    private static function session(mixed $row): ?array
    {
        if (! is_array($row) || ! is_string($row['id'] ?? null) || preg_match(self::SESSION_ID, $row['id']) !== 1 || ! in_array($row['state'] ?? null, self::STATES, true)
            || ! is_string($row['user_id'] ?? null) || ! is_string($row['reason'] ?? null) || ! in_array($row['transport'] ?? null, ['ssh', 'telnet'], true)
            || ! is_int($row['created_at_unix_seconds'] ?? null)) {
            return null;
        }
        $closeReason = $row['close_reason'] ?? null;

        return [
            'id' => $row['id'], 'user_id' => $row['user_id'], 'transport' => $row['transport'], 'reason' => $row['reason'], 'state' => $row['state'],
            'close_reason' => is_string($closeReason) && preg_match('/^[a-z_]{1,40}$/D', $closeReason) === 1 ? $closeReason : null,
            'recording' => ($row['recording'] ?? false) === true,
            'bytes_in' => is_int($row['bytes_in'] ?? null) ? $row['bytes_in'] : 0, 'bytes_out' => is_int($row['bytes_out'] ?? null) ? $row['bytes_out'] : 0,
            'created_at_unix_seconds' => $row['created_at_unix_seconds'],
            'opened_at_unix_seconds' => is_int($row['opened_at_unix_seconds'] ?? null) ? $row['opened_at_unix_seconds'] : null,
            'ended_at_unix_seconds' => is_int($row['ended_at_unix_seconds'] ?? null) ? $row['ended_at_unix_seconds'] : null,
        ];
    }
}
