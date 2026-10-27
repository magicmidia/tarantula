<?php

namespace App\Http\Controllers;

use App\Http\Controllers\Concerns\SendsServerMutations;
use App\Services\ServerApi;
use App\Support\AssetOperationsPanels;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;

/**
 * Operações do detalhe do dispositivo (03-T20/T21): coleta manual, chaves de host SSH, âncora TLS do REST, política de
 * transporte (Telnet) e credenciais vinculadas. O PHP só confere a forma e repassa (DEC-034): quem pode, o escopo, a validade
 * e cada regra são do SERVER, e a resposta dele é o que a pessoa vê. Falha de transporte e 5xx DEPOIS do envio são resultado
 * INCERTO (nunca "não foi feito"); a repetição com os mesmos dados reaproveita a Idempotency-Key da tela.
 */
class AssetOperationsController extends Controller
{
    use SendsServerMutations;

    private const ALGORITHMS = ['ssh-ed25519', 'ecdsa-sha2-nistp256', 'ecdsa-sha2-nistp384', 'ecdsa-sha2-nistp521', 'ssh-rsa'];

    private const STALE = 'O registro mudou desde a leitura. Recarregue a página e confira o estado atual antes de tentar de novo.';

    private const REUSED = 'A chave de operação foi reutilizada com outros dados. Recarregue a página e tente de novo.';

    // ---------------------------------------------------------------- Coleta

    /**
     * Janela de coletas recentes do dispositivo, em JSON para a tela renovar o andamento e paginar sem recarregar tudo:
     * `?ids=a,b` reabre só essas solicitações; `?cursor=` pede a página seguinte.
     */
    public function collections(Request $request, string $organizationId, string $assetId, ServerApi $api): JsonResponse
    {
        $panels = new AssetOperationsPanels($api, (string) $request->session()->get('server_token'), $this->org($organizationId), $assetId);
        $ids = $request->query('ids');
        if (is_string($ids) && $ids !== '') {
            $list = array_values(array_filter(explode(',', $ids), fn (string $id): bool => preg_match('/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D', $id) === 1));
            $found = $panels->collections(array_slice($list, 0, 20));
            $body = ['state' => $found === null ? 'unavailable' : 'ready', 'data' => $found ?? []];
        } else {
            $body = $panels->recent(is_string($request->query('cursor')) && $request->query('cursor') !== '' ? $request->query('cursor') : null);
        }
        if ($panels->unauthorized()) {
            self::expired($request);

            return response()->json(['state' => 'unauthorized'], 401, ['Cache-Control' => 'no-store']);
        }

        return response()->json($body, 200, ['Cache-Control' => 'no-store']);
    }

    public function collect(Request $request, string $organizationId, string $assetId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['model_sha256' => ['required', 'string', 'regex:/^[0-9a-f]{64}$/D'], 'idempotency_key' => self::idempotencyKeyRules()],
            ['model_sha256.required' => 'Escolha o modelo de equipamento da coleta.', 'model_sha256.regex' => 'Escolha um modelo da lista.']);
        // Sem porta nem âncora TLS no corpo: a porta é do modelo e a âncora é dado do ativo (PUT .../rest-trust).
        $result = $this->mutate($request, $api, 'POST', $this->org($organizationId).'/collections', ['model_sha256' => $input['model_sha256'], 'asset_id' => $assetId],
            ['Idempotency-Key' => $input['idempotency_key']], 'collect', ['model_sha256' => 'model_sha256', 'flow' => 'collect', 'asset_id' => 'collect'], [
                403 => ['collect', 'Sem permissão de coleta neste ativo. Coletar exige uma permissão de operação (coleta) válida e que cubra este dispositivo, para QUALQUER papel: '
                    .'administradores também precisam recebê-la (Usuários e permissões → Permissões de operação). Uma organização suspensa também não aceita coletas. Nada foi solicitado.'],
                404 => ['collect', 'A organização ou o dispositivo não foi encontrado (o dispositivo pode ter sido excluído). Nada foi solicitado.'],
                'collection_in_progress' => ['collect', 'Este dispositivo já tem uma coleta em andamento. Acompanhe-a abaixo; o SERVER só aceita outra quando ela terminar.'],
                'too_many_open_jobs' => ['collect', 'A organização atingiu o limite de coletas abertas ao mesmo tempo. Espere algumas terminarem e tente de novo.'],
                'nothing_to_collect' => ['collect', 'O SERVER não encontrou nada a coletar neste dispositivo agora.'],
                409 => ['collect', self::REUSED],
                'model_not_found' => ['model_sha256', 'O modelo escolhido não existe mais no SERVER. Recarregue a página e escolha outro.'],
                'model_invalid' => ['model_sha256', 'O SERVER não aceita este modelo para coletar.'],
                'flow_not_collectable' => ['collect', 'O modelo escolhido não coleta configuração por esse fluxo.'],
                'no_collect_flow' => ['model_sha256', 'O modelo escolhido não declara nenhum fluxo de coleta de configuração.'],
                'transport_unsupported' => ['collect', 'O SERVER ainda não executa coletas por SNMP; o transporte deste modelo não é suportado agora.'],
                'telnet_not_enabled' => ['collect', 'O Telnet não está habilitado para este dispositivo: ele precisa estar ligado na organização e no dispositivo (aba Segurança).'],
                'asset_unavailable' => ['collect', 'O dispositivo está descomissionado ou não tem IP de gerenciamento; o SERVER não coleta assim. Corrija o cadastro e tente de novo.'],
                413 => ['collect', 'O pedido passou do limite aceito pelo SERVER.'],
                422 => ['collect', 'O SERVER recusou o pedido de coleta. Nada foi solicitado.'],
            ]);
        if ($result instanceof RedirectResponse) {
            return $result;
        }

        return $this->landing($organizationId, $assetId, 'coleta', 'Pedido de coleta aceito pelo SERVER (recibo '.$this->shortId($result->json('id')).'). Ainda não foi executado: acompanhe o andamento abaixo.');
    }

    public function cancel(Request $request, string $organizationId, string $assetId, string $collectionId, ServerApi $api): RedirectResponse
    {
        $result = $this->mutate($request, $api, 'POST', $this->org($organizationId).'/collections/'.rawurlencode($collectionId).'/cancel', null, [], 'cancel', [], [
            403 => ['cancel', 'Só quem pediu a coleta, ou um administrador da organização, pode cancelá-la.'],
            404 => ['cancel', 'A solicitação de coleta não foi encontrada.'],
        ]);
        if ($result instanceof RedirectResponse) {
            return $result;
        }

        return $this->landing($organizationId, $assetId, 'coleta', 'Cancelamento registrado no SERVER. O que já estava em execução só para quando o AGENT confirmar; confira o estado abaixo.');
    }

    // ---------------------------------------------------------------- Chaves de host SSH

    public function registerHostKey(Request $request, string $organizationId, string $assetId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'algorithm' => ['required', 'in:'.implode(',', self::ALGORITHMS)],
            'fingerprint' => ['required', 'string', 'regex:/^SHA256:[A-Za-z0-9+\/]{43}$/D'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ], ['fingerprint.regex' => 'Informe a impressão digital no formato SHA256:… (43 caracteres), como o ssh-keygen -lf mostra.', 'algorithm.required' => 'Escolha o algoritmo da chave.']);
        $result = $this->mutate($request, $api, 'POST', $this->asset($organizationId, $assetId).'/host-keys', ['algorithm' => $input['algorithm'], 'fingerprint' => $input['fingerprint']],
            ['Idempotency-Key' => $input['idempotency_key']], 'host_key', ['algorithm', 'fingerprint'], [
                403 => ['host_key', 'Só administradores da organização registram chaves de host.'],
                404 => ['host_key', 'O dispositivo não foi encontrado ou foi excluído.'],
                'too_many_host_keys' => ['host_key', 'Já há 8 chaves candidatas aguardando decisão neste dispositivo. Aprove ou revogue alguma antes de registrar outra.'],
                409 => ['host_key', self::REUSED],
            ]);
        if ($result instanceof RedirectResponse) {
            return $result;
        }
        $changed = is_string($result->json('changed_from'));

        return $this->landing($organizationId, $assetId, 'seguranca', $changed
            ? 'Chave registrada como candidata. ATENÇÃO: ela é DIFERENTE da chave aprovada deste dispositivo; o SERVER registrou a mudança. Não aprove sem confirmar a origem.'
            : 'Chave registrada como candidata. Ela só é confiável depois de aprovada por um administrador.');
    }

    public function decideHostKey(Request $request, string $organizationId, string $assetId, string $hostKeyId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['state' => ['required', 'in:approved,revoked'], 'revision' => ['required', 'integer', 'min:1'], 'idempotency_key' => self::idempotencyKeyRules()]);
        $result = $this->mutate($request, $api, 'PATCH', $this->asset($organizationId, $assetId).'/host-keys/'.rawurlencode($hostKeyId), ['state' => $input['state']],
            ['If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key']], 'host_key', ['state'], [
                403 => ['host_key', 'Só administradores da organização aprovam ou revogam chaves de host.'],
                404 => ['host_key', 'A chave não foi encontrada (aprovar também exige um dispositivo que não esteja excluído).'],
                'host_key_invalid_transition' => ['host_key', 'A chave já está nesse estado ou já foi revogada (a revogação é definitiva). Recarregue a página.'],
                409 => ['host_key', self::REUSED],
                412 => ['host_key', self::STALE],
                428 => ['host_key', self::STALE],
            ]);
        if ($result instanceof RedirectResponse) {
            return $result;
        }

        return $this->landing($organizationId, $assetId, 'seguranca', $input['state'] === 'approved'
            ? 'Chave de host aprovada pelo SERVER. A chave aprovada antes, do mesmo algoritmo, foi revogada.'
            : 'Chave de host revogada pelo SERVER. A revogação é definitiva.');
    }

    // ---------------------------------------------------------------- Âncora TLS do REST

    public function setRestTrust(Request $request, string $organizationId, string $assetId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'certificate_sha256' => ['required', 'string', 'regex:/^[0-9a-f]{64}$/D'],
            'revision' => ['nullable', 'integer', 'min:1'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ], ['certificate_sha256.regex' => 'Informe o SHA-256 do certificado: 64 dígitos hexadecimais minúsculos.', 'certificate_sha256.required' => 'Informe o SHA-256 do certificado.']);
        $headers = ['Idempotency-Key' => $input['idempotency_key']];
        if (isset($input['revision'])) {
            $headers['If-Match'] = '"'.$input['revision'].'"';
        }
        $result = $this->mutate($request, $api, 'PUT', $this->asset($organizationId, $assetId).'/rest-trust', ['certificate_sha256' => $input['certificate_sha256']], $headers, 'rest_trust',
            ['certificate_sha256'], [
                403 => ['rest_trust', 'Só administradores da organização definem a âncora TLS.'],
                404 => ['rest_trust', 'O dispositivo não foi encontrado.'],
                'asset_without_address' => ['rest_trust', 'O dispositivo não tem IP de gerenciamento: a âncora é presa a esse endereço. Cadastre o IP e aprove de novo.'],
                409 => ['rest_trust', self::REUSED],
                412 => ['rest_trust', self::STALE],
                428 => ['rest_trust', 'Este dispositivo já tem uma âncora (mesmo revogada). Recarregue a página e use a ação de substituir ou aprovar de novo.'],
                422 => ['rest_trust', 'O SERVER recusou a âncora. Nada foi alterado.'],
            ]);
        if ($result instanceof RedirectResponse) {
            return $result;
        }

        return $this->landing($organizationId, $assetId, 'seguranca', 'Âncora TLS aprovada pelo SERVER para o IP de gerenciamento atual do dispositivo.');
    }

    public function revokeRestTrust(Request $request, string $organizationId, string $assetId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['revision' => ['required', 'integer', 'min:1'], 'idempotency_key' => self::idempotencyKeyRules()]);
        $result = $this->mutate($request, $api, 'DELETE', $this->asset($organizationId, $assetId).'/rest-trust', null,
            ['If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key']], 'rest_trust', [], [
                403 => ['rest_trust', 'Só administradores da organização revogam a âncora TLS.'],
                404 => ['rest_trust', 'O dispositivo não tem âncora TLS.'],
                'rest_trust_revoked' => ['rest_trust', 'A âncora já estava revogada. Recarregue a página.'],
                409 => ['rest_trust', self::REUSED],
                412 => ['rest_trust', self::STALE],
                428 => ['rest_trust', self::STALE],
            ]);
        if ($result instanceof RedirectResponse) {
            return $result;
        }

        return $this->landing($organizationId, $assetId, 'seguranca', 'Âncora TLS revogada pelo SERVER. Nenhuma credencial vai à interface REST deste dispositivo até uma nova aprovação.');
    }

    // ---------------------------------------------------------------- Política de transporte (Telnet)

    public function setOrganizationTransport(Request $request, string $organizationId, string $assetId, ServerApi $api): RedirectResponse
    {
        return $this->setTransport($request, $api, 'PUT', $this->org($organizationId).'/transport-policy', $organizationId, $assetId, 'org_transport',
            'Telnet na organização: %s pelo SERVER.');
    }

    public function setAssetTransport(Request $request, string $organizationId, string $assetId, ServerApi $api): RedirectResponse
    {
        return $this->setTransport($request, $api, 'PATCH', $this->asset($organizationId, $assetId).'/transport-policy', $organizationId, $assetId, 'asset_transport',
            'Telnet neste dispositivo: %s pelo SERVER.');
    }

    private function setTransport(Request $request, ServerApi $api, string $method, string $path, string $organizationId, string $assetId, string $key, string $done): RedirectResponse
    {
        $input = $request->validate(['telnet_enabled' => ['required', 'boolean'], 'revision' => ['required', 'integer', 'min:1'], 'idempotency_key' => self::idempotencyKeyRules()]);
        $enabled = filter_var($input['telnet_enabled'], FILTER_VALIDATE_BOOLEAN);
        $result = $this->mutate($request, $api, $method, $path, ['telnet_enabled' => $enabled],
            ['If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key']], $key, [], [
                403 => [$key, 'Só administradores da organização mudam a política de transporte. Operador com todas as permissões também não pode.'],
                404 => [$key, 'A organização ou o dispositivo não foi encontrado.'],
                409 => [$key, self::REUSED],
                412 => [$key, self::STALE],
                428 => [$key, self::STALE],
            ]);
        if ($result instanceof RedirectResponse) {
            return $result;
        }

        return $this->landing($organizationId, $assetId, 'seguranca', sprintf($done, $enabled ? 'habilitado' : 'desabilitado'));
    }

    // ---------------------------------------------------------------- Credenciais vinculadas

    public function linkCredential(Request $request, string $organizationId, string $assetId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate([
            'credential_id' => ['required', 'string', 'regex:/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/D'],
            'priority' => ['required', 'integer', 'between:1,100'],
            'idempotency_key' => self::idempotencyKeyRules(),
        ], ['credential_id.required' => 'Escolha o perfil de credencial.', 'priority.between' => 'A prioridade vai de 1 (tentada primeiro) a 100.']);
        $result = $this->mutate($request, $api, 'POST', $this->asset($organizationId, $assetId).'/credentials', ['credential_id' => $input['credential_id'], 'priority' => (int) $input['priority']],
            ['Idempotency-Key' => $input['idempotency_key']], 'credential_link', ['credential_id', 'priority'], [
                403 => ['credential_link', 'Só administradores da organização vinculam credenciais a dispositivos.'],
                404 => ['credential_link', 'O dispositivo não foi encontrado.'],
                'credential_already_linked' => ['credential_link', 'Este perfil já está vinculado ao dispositivo.'],
                'credential_expired' => ['credential_link', 'O perfil está expirado. Renove-o em Credenciais ou escolha outro.'],
                'too_many_credentials' => ['credential_link', 'O dispositivo já tem 8 credenciais vinculadas, o limite. Desvincule uma antes.'],
                409 => ['credential_link', self::REUSED],
            ]);
        if ($result instanceof RedirectResponse) {
            return $result;
        }

        return $this->landing($organizationId, $assetId, 'seguranca', 'Perfil vinculado pelo SERVER. Vincular não habilita Telnet nem dá permissão de operar o equipamento.');
    }

    public function unlinkCredential(Request $request, string $organizationId, string $assetId, string $linkedCredentialId, ServerApi $api): RedirectResponse
    {
        $input = $request->validate(['revision' => ['required', 'integer', 'min:1'], 'idempotency_key' => self::idempotencyKeyRules()]);
        $result = $this->mutate($request, $api, 'DELETE', $this->asset($organizationId, $assetId).'/credentials/'.rawurlencode($linkedCredentialId), null,
            ['If-Match' => '"'.$input['revision'].'"', 'Idempotency-Key' => $input['idempotency_key']], 'credential_link', [], [
                403 => ['credential_link', 'Só administradores da organização desvinculam credenciais.'],
                404 => ['credential_link', 'O vínculo não foi encontrado (talvez já tenha sido removido). Recarregue a página.'],
                409 => ['credential_link', self::REUSED],
                412 => ['credential_link', self::STALE],
                428 => ['credential_link', self::STALE],
            ]);
        if ($result instanceof RedirectResponse) {
            return $result;
        }

        return $this->landing($organizationId, $assetId, 'seguranca', 'Vínculo removido pelo SERVER. O perfil continua cadastrado.');
    }

    // ----------------------------------------------------------------

    private function org(string $organizationId): string
    {
        return '/api/v1/organizations/'.rawurlencode($organizationId);
    }

    private function asset(string $organizationId, string $assetId): string
    {
        return $this->org($organizationId).'/assets/'.rawurlencode($assetId);
    }

    /** Volta à aba de origem (caminho montado aqui, nunca vindo do Referer) com a mensagem do SERVER. */
    private function landing(string $organizationId, string $assetId, string $tab, string $message): RedirectResponse
    {
        return redirect('/organizations/'.rawurlencode($organizationId).'/assets/'.rawurlencode($assetId).'?tab='.$tab)->with('success', $message);
    }

    private function shortId(mixed $id): string
    {
        return is_string($id) && $id !== '' ? mb_substr($id, 0, 12) : 'sem número';
    }
}
