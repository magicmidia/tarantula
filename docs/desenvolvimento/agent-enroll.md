# Inscrição do AGENT: `tarantula-agent enroll` (02-T10, parte `enroll`)

Código: `Tarantula-AGENT/src/enroll.rs` (cliente, token, erros), `src/identity.rs` (`validate_chain`/`parse_chain`, instalação), `src/main.rs` (subcomando), `src/config.rs` (`server.enroll_url`). Testes: unitários de `enroll.rs`, `main.rs` e `config.rs`; `tests/enroll_chain.rs`, `tests/enroll_flow.rs`, `tests/enroll_e2e.rs` (apoio em `tests/enroll_support/`). Contrato do endpoint: [ond02-contratos.md](ond02-contratos.md) (02-T9) e [PKI-AGENT.md](../arquitetura/PKI-AGENT.md) §4. Identidade em repouso: [agent-identidade.md](agent-identidade.md). Processo: [agent-servico.md](agent-servico.md).

## Uso

```text
tarantula-agent enroll --config <arquivo.toml> --token-stdin
tarantula-agent enroll --config <arquivo.toml> --token-file <arquivo-absoluto>
```

O serviço (`run`) tem de estar parado: `enroll` toma a mesma trava de instância (`agent.lock`). O segredo mestre é o mesmo do `run` (DPAPI no Windows, credencial systemd no Linux); o `init` do Windows deve ter sido feito antes.

```toml
[server]
uri  = "https://servidor.exemplo:7443"      # gRPC mTLS (usado pelo run)
name = "servidor.exemplo"                   # nome TLS esperado, também no enroll
root_certificate = "/etc/tarantula-agent/ca.pem"   # ÚNICA âncora do enroll
enroll_url = "https://servidor.exemplo:7444"       # novo; https://host[:porta], sem credenciais/caminho/consulta
```

`enroll_url` é opcional para o `run`; sem ele o `enroll` sai com 3. O caminho (`/agent/v1/enroll`) é fixo. O token (`TARENR_` + 64 hexadecimais minúsculos, entregue pelo administrador, normalmente via assistente da WEB 02-T17) entra **somente** por:

* `--token-stdin`: lê até o fim da entrada (no máximo 256 bytes; uma quebra de linha final é aceita). Ex.: `printf '%s' "$TOKEN" | tarantula-agent enroll ... --token-stdin` (em shell, o token fica no histórico do shell do operador; prefira ler de um arquivo ou do gerenciador de segredos).
* `--token-file`: caminho absoluto, arquivo regular, sem link em nenhum componente, ≤ 256 bytes e (Unix) sem acesso de grupo/outros (`chmod 600`). No Windows a ACL do arquivo **não** é verificada (limite registrado; use diretório de acesso restrito e apague o arquivo depois).

Um valor de token em argv (`--token X`, `--token=X`, posicional) não parseia: o uso incorreto sai com 2 e **não** ecoa o argumento. Uma variável de ambiente `TARANTULA_*` com `TOKEN` no nome, ou qualquer variável cujo valor comece com `TARENR_`, faz o comando recusar (2) antes de ler stdin, tocar a rede ou gerar chave.

## O que o comando faz (ordem)

1. Carrega a configuração; recusa token no ambiente; toma a trava de instância (8 se ocupada); carrega o segredo mestre.
2. Abre `identity/`. **Já inscrito** (existe `identity.installed`): sai com 9 sem ler o token e sem rede.
3. Lê o token (stdin/arquivo), lê `server.root_certificate`.
4. `begin_enrollment`: gera a chave ECDSA P-256 **ou retoma a pendente** (`identity.pending`, selada) e monta o CSR; a chave é persistida **antes** do POST.
5. `POST https://<enroll_url>/agent/v1/enroll`: TLS 1.3/1.2 verificado **somente** contra `server.root_certificate` e o nome `server.name` (sem raízes do sistema, sem fallback); `Authorization: Bearer <token>`; corpo `{"agent_instance_id": "<32 hex>", "csr_pem": "..."}` (identificador em campo próprio, nunca no CSR). Sem redirecionamento seguido; prazo de 10 s para conectar e 30 s no total; cabeçalho ≤ 16 KiB, corpo ≤ 32 KiB, `Content-Length` obrigatório e exato, sem `Transfer-Encoding`.
6. Resposta 200 (`application/json`): confere `agent_instance_id`, valida a cadeia (abaixo) e `not_after_unix_seconds == not_after da folha`.
7. `install_certificate`: revalida a cadeia, confere que a folha certifica a chave pendente, grava `identity.installed` e **só depois** remove `identity.pending`.
8. Registra `enroll_complete` (`leaf_sha256`, `not_after_unix`) em stderr (JSON). Nunca imprime token, chave ou PEM. `stdout` fica vazio.

Validação da cadeia (`identity::validate_chain`/`parse_chain`, fecha a parte local da dívida B4): 1 a 8 certificados; folha não-CA, `clientAuth` explícito e `digitalSignature` se houver `keyUsage`; cada certificado é assinado pelo seguinte, que é CA (`keyCertSign` se declarado) e cujo assunto é o emissor do anterior, respeitando `pathlen`; um último certificado autoassinado confere a própria assinatura; só ECDSA P-256 + SHA-256. Sem relógio: a validade temporal não é avaliada (DEC-036). Quando um certificado de raiz esperado é fornecido à função, a cadeia tem de terminar nele ou ser assinada por ele.

> **Limite aberto (decisão do Gerente):** o AGENT **não** tem a raiz gerenciada (`root.cert.pem` do SERVER); `server.root_certificate` é a CA do operador que assina o certificado de **servidor**, outra hierarquia. Por isso o `enroll` hoje não ancora o fim da cadeia numa raiz: a função aceita a raiz esperada (testada), mas nada a fornece. Opções: (a) campo opcional de configuração com a raiz gerenciada (a WEB exibiria o SHA-256 junto do token); (b) aceitar que a autenticidade da resposta vem do TLS ancorado em `server.root_certificate` (o SERVER recusa no handshake qualquer cadeia que não termine na sua raiz). Não implementado sem decisão.

## Códigos de saída

| Código | Significado | O que fazer |
|---|---|---|
| 0 | Inscrito; identidade instalada | Iniciar o serviço (`run`) |
| 2 | Uso incorreto; token malformado/ilegível/em arquivo permissivo/no ambiente | Corrigir a invocação; nada foi enviado |
| 3 | Configuração inválida ou `server.enroll_url` ausente | Corrigir o TOML |
| 4 | Segredo mestre ou armazenamento da identidade indisponível | Ver `init`/credencial; a trava de instância também usa 4 se inutilizável |
| 6 | `server.root_certificate` inutilizável | Corrigir o arquivo da CA do operador |
| 8 | Outro processo AGENT usa o `state_dir` | Parar o serviço |
| 9 | Já inscrito | Nada a fazer (reenrollment é da 02-T12) |
| 10 | Token recusado (`enrollment_denied`: inválido, expirado, revogado, já usado, identificador/chave já inscritos; o servidor não distingue) | Pedir novo grant; ver recuperação |
| 11 | Rede, prazo, protocolo, 429, 503 ou status inesperado (inclui redirecionamento) | Repetir depois, **com o mesmo token** |
| 12 | O servidor recusou o pedido (400/413) ou a resposta falhou na validação local; nada instalado, chave pendente preservada | Ver recuperação |
| 13 | O certificado do servidor não é reconhecido por `server.root_certificate` (o token **não** foi enviado) | Conferir a CA e o endereço; possível MITM |

Mensagens de erro são estáticas; do corpo do servidor só se repete o `code` do Problem se estiver numa lista fechada (`enrollment_denied`, `invalid_request`, `unsupported`, `payload_too_large`, `rate_limited`, `database_unavailable`); qualquer outro vira `unknown`.

## Modelo de ameaça

| Ameaça | Controle | Prova |
|---|---|---|
| MITM captura o token | âncora exclusiva `server.root_certificate`; a falha TLS ocorre antes de enviar qualquer byte da requisição | `a_server_certificate_outside_the_anchor...`, `a_wrong_anchor_is_refused...` (grant continua `issued`); mutação: verificador que aceita tudo falha 3 testes |
| Token em histórico/ps/ambiente | só stdin/arquivo privado; argv e ambiente recusados; `Zeroizing`; `Debug` redigido; nunca em log | `a_token_in_argv_or_the_environment...`, varredura de stdout/stderr e do `state_dir` |
| Resposta do servidor maliciosa/defeituosa | cadeia validada por inteiro antes de instalar; limites de tamanho; sem redirecionamento; `agent_instance_id` e `not_after` conferidos | `hostile_or_broken_answers...` (18 casos) e `enroll_chain` |
| Perda da chave pendente por resposta ruim | `identity.pending` só some depois de gravar `identity.installed`; validação antes | `an_invalid_or_foreign_certificate_never_replaces_the_pending_key`; mutação (remover a pendente antes de validar) falha 7 testes |
| Resposta perdida / queda | chave persistida antes do POST; retry com a mesma SPKI recebe o mesmo certificado | `a_lost_response_is_recovered...` (SERVER real), `a_crash_between_key_generation_and_install...` |
| Dois processos | trava de instância | `exit_codes_distinguish...` (8); mutação falha |
| Vazamento por mensagem do servidor | lista fechada de `code`; mensagens estáticas | `statuses_map_to_typed_errors...`, caso "hostile page" |

## Recuperação

* **Resposta perdida, rede, 429/503 (11):** repetir o mesmo comando com o **mesmo token** enquanto o grant estiver válido. A chave pendente é reutilizada; o SERVER devolve o mesmo certificado (nova prova de posse). Não gere chave nova nem apague `identity.pending`.
* **Queda entre a geração da chave e a instalação:** idem; `IdentityStore::open` limpa temporários e conclui uma instalação interrompida.
* **Token recusado (10):** o grant foi consumido por outra chave, expirou ou foi revogado. Peça novo grant ao administrador. Para trocar a chave pendente (apenas com o serviço parado e depois de confirmar com o administrador que o grant anterior foi revogado), remova `<state_dir>/identity/identity.pending`; o próximo `enroll` gera outra. **Atenção:** um identificador de AGENT já inscrito no SERVER só aceita novo grant de **reenrollment** (02-T12); até lá, o administrador precisa revogar a identidade.
* **Cadeia inválida (12) com o SERVER já tendo emitido:** a chave pendente continua selada e nada foi instalado, mas o grant foi consumido. É defeito do SERVER ou da rede: preserve o stderr, peça ao administrador para revogar a identidade/grant e emitir outro.
* **Servidor não confiável (13):** não repita com outro endereço sem conferir o SHA-256 da CA com o administrador; o token pode ser reutilizado depois de corrigido, pois não saiu da máquina.

## Dependências (P-01)

Nenhuma crate nova. `rustls =0.23.45` e `tokio-rustls =0.26.6` (`rustls`: Apache-2.0 OR ISC OR MIT; `tokio-rustls`: MIT OR Apache-2.0; já no `Cargo.lock` via tonic e como dev-dependencies do AGENT, mesmas versões fixadas no SERVER) passaram de `[dev-dependencies]` a `[dependencies]`; o recurso `io-util` do `tokio` (já dependência) foi habilitado. Não há cliente HTTP no AGENT; o cliente é um POST HTTP/1.1 mínimo sobre `tokio-rustls` porque a requisição é única e o contrato é fixo. `Cargo.lock` inalterado.

## Provas e limites

Executado (Windows 11 e Linux/Podman): unitários, `enroll_chain` (7), `enroll_flow` (9, binário real e servidor HTTPS falso bom/hostil), `enroll_e2e` (5, SERVER real com PKI gerenciada e PostgreSQL 18.6 descartável em loopback, banco `tarantula_test_l2_e2e` removido ao final: grant → `enroll` → identidade → sessão mTLS com evento confirmado → `run` chega a `agent_started`; resposta perdida; token reutilizado; âncora errada; queda antes do POST). Mutação provada: âncora, assinatura, EKU, `pathlen`, raiz esperada, nome do emissor, remoção da pendente antes de validar, token por argv, token por ambiente, trava de instância, lista de `code`, conferência de `not_after`/identificador, teto do corpo.

Não executado ou limitado: o prazo de conexão (10 s) não tem teste (o prazo total tem); bytes do token e do PEM passam por buffers do rustls/tokio que o código não zera; checagem de permissão do arquivo de token só existe no Unix; NTS, plataformas da matriz (Windows Server 2025, Ubuntu 24.04/26.04 nativos) e serviço SCM/systemd reais; reenrollment/renovação (02-T12); raiz gerenciada ancorada no AGENT (ver limite aberto).
