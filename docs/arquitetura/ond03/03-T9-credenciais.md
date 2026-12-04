> Parte do [CONTRATO-OND-03](../CONTRATO-OND-03.md) (índice, convenções comuns e estado por tarefa). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes.

## Credenciais (03-T9)

Escopo: perfis de credencial por organização e vínculo ativo↔credencial no SERVER (`src/credential_profiles.rs`, migração
`0080_credential_profiles.sql`, `Tarantula-SERVER/protocol/admin.openapi.yaml`). **Fora daqui (03-T10):** entrega ao AGENT
(`CredentialBundle`), cofre local do AGENT, cofre externo, política de expiração DEC-026 em execução.

### Tipos e dados

| Tipo | Identificador (não secreto, `username`) | Segredo (somente-escrita) |
|---|---|---|
| `ssh_password` | obrigatório | `password`; `enable_secret` opcional (segredo de elevação de CLI, ex.: Cisco IOS `enable`) |
| `ssh_key` | obrigatório | `private_key` (texto PEM/OpenSSH, até 16 KiB); `passphrase` e `enable_secret` opcionais |
| `telnet_password` | opcional (DEC-038: o transporte continua exigindo os dois interruptores) | `password`; `enable_secret` opcional |
| `snmp_v2c` | ausente | `community` |
| `snmp_v3` | obrigatório (nome de segurança USM) | `auth_password`, `priv_password` (ambos opcionais; `priv` só com `auth`) |
| `https_token` | ausente | `token` (até 4 KiB) |
| `https_basic` | obrigatório | `password` |

`enable_secret` (07-T20) é só para credencial de dispositivo: com finalidade `git_export` (ou qualquer tipo sem login em CLI) é recusado com `not_allowed`. Uma versão antiga do AGENT não o conhece e recusa a credencial que o traz.

Metadados visíveis: `id`, `name` (único por organização sem caixa, entre os perfis não excluídos), `type` (imutável), `description`,
`username`, `expires_at_unix_seconds` (opcional; primeiro segundo sem validade), `state` (`active`/`expired`, calculado), `revision`
(ETag, move a cada mudança, inclusive do segredo), `secret_revision` (move na troca do segredo e, desde a 0457/FIA4, na troca do usuário, que também é material entregue ao AGENT). Protocolos SNMPv3 (SHA/AES) e outros
parâmetros não secretos de transporte viajam com o transporte em 03-T10, não aqui.

**Engine ID SNMPv3 (decisão do Gerente; 03-T10; implementado em B7, ver [B7-snmp-engine-id.md](B7-snmp-engine-id.md)):** o engine ID do agente SNMP é guardado **por ativo** no inventário/credencial (confiança no primeiro uso ou valor configurado) e uma mudança gera alerta. A descoberta de engine do USM (RFC 3414 §4) não é autenticada e a mesma credencial pode servir a vários ativos; sem a fixação por ativo o cliente só fixa o engine dentro da sessão (`SnmpClient::engine_id()`). Detalhes em `docs/desenvolvimento/agent-snmp.md`.

### Segredo: invariantes

1. **Somente-escrita.** Nenhuma resposta (criação, leitura, lista, rotação, exclusão), evento de auditoria, registro de idempotência,
   Problem Details ou tabela em claro contém o segredo, o seu tamanho ou um resumo dele (varredura por marcador sentinela em
   `tests/credential_profiles.rs`, com controle positivo).
2. **Cifra.** AES-256-GCM (`ring`), nonce aleatório de 96 bits por gravação, chave dedicada `TARANTULA_CREDENTIAL_KEY` (64 hex)
   derivada por HKDF-SHA256 com sal e rótulos próprios (`tarantula/server/credentials/v1`); independente de `TARANTULA_TOTP_KEY`,
   `TARANTULA_ARTIFACT_KEY` e `TARANTULA_PKI_KEY` (o `serve` recusa chave igual a qualquer outra definida). Ausente: o SERVER sobe, a
   leitura de metadados funciona e toda gravação de segredo responde `503 credential_encryption_unavailable` sem gravar nada (falha
   fechada); definida e inválida: não sobe.
   **Valor de verificação da chave:** o primeiro `serve` com a chave grava `HMAC(subchave, "kcv")` em `credential_key_check` (uma linha,
   migração 0080) pela rotina `register_credential_key_check` (SECURITY DEFINER, fechada a `PUBLIC`, executável pelo runtime; a tabela
   não é legível nem gravável pelo runtime, e a rotina só insere se a linha não existe, então uma chave errada nunca substitui a
   registrada). Todo início seguinte compara em tempo constante e **recusa subir** se `TARANTULA_CREDENTIAL_KEY` estiver definida e
   diferir (mensagem fixa, sem chave nem valor). Sem chave definida: sobe como antes. Escolha: gravar pelo próprio `serve` (credencial de
   runtime, via rotina) em vez de um comando de console, porque é o único caminho que existe em toda instalação e a rotina não permite
   troca; quem tem a credencial de manutenção ainda pode editar a linha. **Rotação futura:** coluna `scheme` (hoje 1) nomeia a derivação;
   trocar a chave exige um comando de manutenção que reabre cada segredo com a chave antiga, recifra com a nova (nova `secret_revision`) e
   só então troca a linha, numa transação, tudo fora da aplicação em execução; não implementado.
3. **AAD** = rótulo de versão + organização + perfil (cada parte com prefixo de comprimento) + `secret_revision` (8 bytes). Abrir com
   outra organização, outro perfil ou outra revisão falha; um texto cifrado copiado para outro perfil não abre.
4. **Rotação.** `PUT .../secret` (If-Match) avança `revision` e `secret_revision` em 1 e regrava o texto cifrado para a revisão nova; nada
   selado para a revisão anterior vale para o perfil. A entrega futura (03-T10) deve cifrar/assinar para `(perfil, secret_revision)` e
   recusar o que não bater.
5. **Idempotência.** O resumo do pedido que carrega segredo é HMAC-SHA256 com subchave derivada (não um hash simples do segredo, que seria
   oráculo de adivinhação para quem lê a tabela); a resposta guardada é só metadados. Mesma chave e mesmo corpo repete a resposta sem
   rotacionar duas vezes; mesma chave com outro segredo é `409 idempotency_conflict`.
6. **Privilégios.** O papel de runtime grava o texto cifrado mas só lê as colunas-chave de `credential_secrets` (`SELECT` por coluna); não
   há `DELETE` em perfis nem `UPDATE` de organização, tipo ou id. **03-T10 deve conceder `SELECT (nonce, ciphertext)` na própria
   migração** (decisão visível).
   **Preenchimento (padding).** O JSON do segredo é completado com bytes NUL até múltiplo de 64 antes de cifrar (mínimo 64), então o
   comprimento do texto cifrado revela o tamanho só até 64 bytes (o tamanho exato nunca está em resposta nenhuma). Formato inequívoco: o
   JSON nunca termina em NUL (o `seal` recusa um texto claro que termina em NUL; os valores não têm caracteres de controle), e `open`
   remove os NULs do fim.
7. **Limites herdados.** O corpo da requisição (até 32 KiB) e o `String` decodificado pelo serde passam pela memória do processo antes da
   cifra; o campo é `Zeroizing` e o texto claro a cifrar é montado em buffer com capacidade fixa e zerado, mas cópias do corpo no buffer
   do axum não são zeradas (melhor esforço, não garantia).

### Acesso (T-04, CONTRATO-OND-01 §6)

`Capability::CredentialRead` e `Capability::CredentialManage`: **somente administrador da organização e administrador global**
(acesso global sem vínculo é auditado em leituras, DEC-105). Operador e leitor recebem `403`, inclusive para os nomes (e inclusive onde a chave não está configurada: a checagem da chave vem DEPOIS da autorização, então quem não
administra recebe 403 e não 503); administrador de
outra organização recebe `404` (a organização não existe para ele) e, na própria organização, `404` para o id de um perfil alheio. Não
há grant de operador para credenciais.

### API (todas sob `/api/v1`, autenticação antes de validação, Problem Details com `errors`, `Idempotency-Key` nas mutações, `If-Match` nas que alteram recurso)

| Operação | Rota | Resultado |
|---|---|---|
| listar / criar | `GET`, `POST /organizations/{o}/credentials` | cursor por `lower(name), id`; criação `201` + ETag |
| ler / mudar metadados / excluir | `GET`, `PATCH`, `DELETE /organizations/{o}/credentials/{c}` | `PATCH` não troca tipo nem segredo; `clear_fields` limpa `description`, `username`, `expires_at_unix_seconds`; `DELETE` é lógico (`409 credential_in_use` com vínculo; destrói o texto cifrado; libera o nome) |
| trocar o segredo | `PUT /organizations/{o}/credentials/{c}/secret` | rotação (acima) |
| vínculos do ativo | `GET`, `POST /organizations/{o}/assets/{a}/credentials` | lista ordenada por `priority` (1 primeiro), desempate pela ordem de vínculo; no máximo 8 por ativo (cada tentativa falha contra um equipamento pode contar para bloqueio), sem paginação |
| prioridade / desvincular | `PATCH`, `DELETE /organizations/{o}/assets/{a}/credentials/{c}` | If-Match na revisão do vínculo |

Vínculo: referências compostas `(organization_id, id)` para ativo e perfil (nunca cruza organização); o perfil precisa existir, não estar
excluído nem vencido (`409 credential_expired`); duplicado é `409 credential_already_linked`; o ativo precisa existir na organização e,
para NOVO vínculo, não estar excluído. O administrador **lista** (`GET`) e **remove** (`DELETE`) os vínculos de um ativo excluído
logicamente, para poder liberar o perfil que ele ainda segura; o `409 credential_in_use` da exclusão do perfil traz as contagens
`linked_assets` e `deleted_linked_assets` (nunca quais ativos). O expurgo definitivo do ativo leva os vínculos. Perfil de outra organização é indistinguível de inexistente
(`400 errors.credential_id = not_found`). Corrida entre excluir o perfil e vinculá-lo: o vínculo toma trava compartilhada no perfil, a
exclusão toma trava exclusiva e confere os vínculos; gatilhos no banco recusam, independentemente do código, marcar como excluído um perfil
com vínculo e vincular perfil excluído. Vincular não habilita transporte (Telnet segue DEC-038) nem concede operação (DEC-126).

### Auditoria (DEC-105, sem segredo)

Mutações: `credential.created|updated|secret_replaced|deleted`, `asset_credential.linked|updated|unlinked` (detalhes: ids, tipo, revisões,
prioridade). Leituras só quando o administrador global age sem vínculo: `credential.listed`, `credential.read`, `asset_credential.listed`.

### Pendências para 03-T10

Entrega cifrada, cofre local/externo, combinação por organização, expiração em execução e a leitura do texto cifrado estão na seção
seguinte (03-T10). Seguem abertos: rotação da `TARANTULA_CREDENTIAL_KEY` (B6: `tarantula-server keys rotate --key credential`, uma transação com o SERVER parado, recifra
todos os segredos e o valor de verificação; ver [runbooks.md](../../operacao/runbooks.md#girar-uma-chave-de-aplicação); `scheme` segue 1) e preenchimento de `ssh_key` com validação real do formato da chave.

### Dívidas e observações da revisão do Sênior (03-T9)

- **B4.** Validação (400) vem antes da autorização (403) nos pedidos com corpo, como em `sites`: um leitor com corpo inválido recebe 400.
  Convenção do SERVER, não corrigida aqui; vale revisar junto com os demais recursos.
- **B5.** `ssh_key` valida só a forma (`-----BEGIN … PRIVATE KEY-----`), não faz análise real da chave nem do tipo; erros de chave inválida
  aparecem na coleta (03-T5), não no cadastro.
- **B6.** A zeragem de memória é de melhor esforço: o corpo bruto no buffer do axum e cópias internas do serde fora de `Secret` não são
  zeradas; a corrida excluir/vincular é provada por teste probabilístico (8 rodadas) sobre travas e gatilhos determinísticos.
- (Os textos originais de B4 a B6 da revisão não estavam à mão de quem os registrou: se o Sênior os redigiu de outro modo, esta lista deve
  ser conferida contra o relatório dela.)

