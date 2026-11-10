> Parte do [CONTRATO-OND-03](../CONTRATO-OND-03.md) (índice, convenções comuns e estado por tarefa). Um arquivo por tarefa: trilhas paralelas editam arquivos diferentes.

## SSH e chaves de host (03-T5)

Escopo: transporte SSH do coletor no AGENT (`Tarantula-AGENT/src/collector/{ssh,host_keys}.rs`, migração SQLite `0008_ssh_host_keys.sql`) e o
registro das chaves de host no SERVER (`src/host_keys.rs`, migração `0100_asset_host_keys.sql`, `protocol/admin.openapi.yaml`). Detalhes, limites e
provas: [agent-ssh.md](../../desenvolvimento/agent-ssh.md). Dependência nova (P-01, DEC-127): `russh` 0.63.3 com o backend `ring`.

| Ponto | Contrato |
|---|---|
| Identidade da chave | Impressão digital SHA-256 da chave pública no formato do OpenSSH (`SHA256:` + 43 caracteres base64); a chave pública não é guardada |
| Estados | `candidate` (vista, sem decisão), `approved`, `revoked` (final). No máximo uma aprovada por ativo e algoritmo; aprovar outra do mesmo algoritmo revoga a anterior na mesma transação; no máximo 8 candidatas por ativo |
| Confiança no AGENT | Só chave `approved` com a MESMA impressão digital; qualquer outra (candidata, revogada, de outro algoritmo, desconhecida) é recusada ANTES da autenticação, então a credencial nunca sai |
| Mudança | Chave diferente da aprovada (ou da candidata fixada, política `accept_first_report`) = mudança: a conexão falha, a chave nova vira candidata e há alerta (AGENT: `host_key_alerts`; SERVER: auditoria `asset_host_key.changed`) |
| Política sem chave aprovada (por ativo) | `deny` (padrão): recusa e reporta a chave vista. `accept_first_report`: guarda a primeira como candidata FIXADA e reporta; também não coleta até um administrador aprovar |
| API | `GET/POST /organizations/{o}/assets/{a}/host-keys` e `PATCH .../host-keys/{k}` (`If-Match`); `HostKeyRead`/`HostKeyManage` = somente administrador da organização e administrador global (acesso sem vínculo auditado); operador e leitor recebem `403`, administrador de outra organização `404` |
| Auditoria (sem segredo) | `asset_host_key.candidate_registered`, `.changed`, `.approved`, `.revoked`, `.replaced`, `.revoked_seen`; leitura sem vínculo: `.listed` |
| Tipos de chave | Lista canônica nos dois lados e nos CHECKs (0008 e 0100): `ssh-ed25519`, `ecdsa-sha2-nistp256\|384\|521`, `ssh-rsa`; nomes de assinatura (`rsa-sha2-512`) são recusados; a mesma impressão digital não muda de tipo |
| Chave RSA de cliente | Recusada por padrão (`allow_rsa_client_key = false`, RUSTSEC-2023-0071 na crate `rsa`, sem correção); prefira Ed25519/ECDSA. SHA-1 em assinatura RSA só no perfil `Legacy` |
| Entrega ao AGENT (requisito para 02-T13/03-T13) | O selo do SQLite do AGENT impede forjar, **não impede reverter** (linha antiga com selo válido, cópia antiga do arquivo, linhas apagadas). A entrega deve levar a `revision` da chave do SERVER para dentro do que o selo autentica (AAD) e um **piso de `revision` por ativo** que o AGENT nunca aceita rebaixar; sem isso uma chave revogada pode ser reinstalada |
| **Estado** | **O SSH ainda não é utilizável de ponta a ponta**: a entrega da chave aprovada por **pacote assinado** (com `revision` no selo e piso) está **fechada** (02-T13, revisão do Sênior incluída; ver "Pacote de operação"), mas falta o caminho gRPC próprio para o AGENT registrar candidatas e alertas (o `POST` REST é de administrador, não do AGENT) |
| Lacuna | Item (a), entrega da chave aprovada por pacote assinado: **fechado** em 02-T13. Item (b), o AGENT reportar candidatas/alertas pela sessão: **segue em 03-T13**. Até lá `pending_reports` guarda o que falta entregar e `host_keys::install` é só a porta local de laboratório |

