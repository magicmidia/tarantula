# Processo do AGENT: configuração, supervisor e desligamento (02-T11)

Código: `Tarantula-AGENT/src/main.rs` (comandos e sinais), `config.rs`, `supervisor.rs`, `log.rs`. Testes: unitários dos módulos e `Tarantula-AGENT/tests/agent_process.rs` (binário real em subprocesso). Este documento cobre o **serviço de desenvolvimento**; instalador, pacotes e serviço Windows (SCM) pertencem à OND-07 e ao 02-T12+ (inscrição completa).

## Comandos

```text
tarantula-agent run   --config <arquivo.toml>   # primeiro plano; SIGTERM/SIGINT (Unix) ou Ctrl+C/Ctrl+Break/close/shutdown (Windows) desligam com limpeza
tarantula-agent check --config <arquivo.toml>   # valida e sai (útil como ExecStartPre)
tarantula-agent init  --config <arquivo.toml>   # cria o diretório de estado (0700 no Unix); no Windows cria o segredo mestre protegido por DPAPI
tarantula-agent enroll --config <arquivo.toml> (--token-stdin | --token-file <arquivo>)   # inscrição (serviço parado); ver agent-enroll.md
```

Nenhum segredo trafega por argumento ou variável de ambiente. `--token` e afins são recusados (código 2). O segredo mestre vem do DPAPI (arquivo `master-key.dpapi` no diretório de estado, criado por `init` na conta que executará o AGENT) ou, no Linux, da credencial systemd `tarantula-agent-master-key` (`CREDENTIALS_DIRECTORY` carrega só o caminho). `run` nunca cria nem substitui o segredo mestre.

`run` exige identidade mTLS já instalada (`identity.installed`, ver `agent-identidade.md`), que o comando `enroll` instala (`agent-enroll.md`: token por stdin/arquivo, âncora exclusiva `server.root_certificate`, códigos de saída 9 a 13).

## Configuração (TOML)

```toml
[agent]
instance_id = "00112233445566778899aabbccddeeff"   # 32 hex, não nulo
state_dir   = "/var/lib/tarantula-agent"           # absoluto, existente (init), não gravável por grupo/outros

[server]
uri  = "https://servidor.exemplo:7443"             # só https://host[:porta]
name = "servidor.exemplo"                          # nome TLS esperado no certificado
root_certificate = "/etc/tarantula-agent/ca.pem"   # absoluto, arquivo regular, <= 64 KiB
enroll_url = "https://servidor.exemplo:7444"       # opcional; só o `enroll` o exige (https://host[:porta], mesma validação de uri)
package_signing_key = "<64 hex>"                   # opcional; chave PÚBLICA Ed25519 que assina os pacotes de operação do SERVER (02-T13); ausente = sem pacotes (agendas sem selo, protocolo 1.2)

[sync]                       # opcional
interval_seconds = 30        # 1..=3600 (padrão 30)

[scheduler]                  # opcional
interval_seconds = 5         # 1..=3600 (padrão 5)

[time]
nts_ke_server = "tempo.exemplo"
nts_ke_port = 4460           # opcional
source_uncertainty_ms = 50   # 1..=60000, obrigatório (limite fornecido pelo operador da fonte)

[[organizations]]
id = "org-a"                 # 1..=64 de A-Z a-z 0-9 - _ ; repetição (inclusive só de caixa) recusa o arquivo
binding_revision = 1         # provisório: até o enrollment completo (02-T12) a revisão do vínculo vem daqui
```

Falha fechada com código 3 e mensagem `campo: motivo` (nunca o conteúdo do arquivo): campo desconhecido ou ausente, tipo errado, URL não-`https`, credenciais/caminho/consulta na URL, porta 0 ou >65535, caminho relativo ou com `.`/`..`/NUL, symlink ou junção NTFS em qualquer componente existente, tipo de arquivo errado, arquivo de configuração > 1 MiB, não-UTF-8 ou (Unix) gravável por grupo/outros, diretório de estado gravável por grupo/outros, organização repetida, `binding_revision` 0.

Instância única: `run`, `init` e `enroll` tomam, antes de ler segredo, identidade ou spool, o bloqueio exclusivo `File::try_lock` de `state_dir/agent.lock` (flock/LockFileEx, sem dependência nova), mantido até o fim do processo e liberado pelo sistema se ele morrer (`kill -9`). Segundo processo: log `instance_locked` e código 8. `check` não trava. O `state_dir` deve ter modo 0700 no Unix (qualquer acesso de grupo/outros é recusado).

Layout em `state_dir`: `identity/` (identidade selada), `orgs/<organização>/state.sqlite` (um spool cifrado por organização, chave derivada do segredo mestre) e, no Windows, `master-key.dpapi`.

## Supervisor

1. Lê o certificado raiz do SERVER, abre a identidade (exige estado `Installed`) e **todos** os stores. Se qualquer store não abrir (chave diferente, base de outra instalação, corrompida), nada é iniciado (código 5): evita servir parte das organizações sem que o operador perceba.
2. Inicia um escalonador local (`run_scheduler_service`) por organização, com a `binding_revision` e o store dela, e UM laço de sincronização (`run_sync_service`) que abre uma única sessão por intervalo para todas as organizações (DEC-124: a sessão é por identidade); as organizações compartilham apenas a identidade, o `boot_id` da execução (aleatório por processo) e a fonte NTS. A identidade em uso e a renovação do certificado ficam com o `IdentityManager` (PKI-AGENT §9).
3. Se o serviço de uma organização **terminar com erro**, só ele é reiniciado, com recuo 1 s dobrando até 60 s (volta a 1 s após 60 s saudáveis). Falha de sincronização com o SERVER não é falha do serviço: registra `sync_unavailable` uma vez por transição e mantém coleta e spool. **Pânico** em uma tarefa de organização é fatal: estado desconhecido, então o supervisor aciona o desligamento das demais, aguarda e sai com código 1 (`organization_task_panicked`); não há reinício automático após pânico.
4. Desligamento: o sinal vira um `watch` compartilhado. O supervisor aguarda até 10 s; o que restar é cancelado (cancelar uma sincronização é seguro: recibos são idempotentes e o spool é SQLite `synchronous=FULL`) e os stores são fechados.

### Códigos de saída

| Código | Significado |
|---|---|
| 0 | desligamento solicitado concluído; `check`/`init` bem-sucedidos |
| 1 | falha interna (runtime, sinais, gerador aleatório, todos os serviços pararam) |
| 2 | uso incorreto da linha de comando |
| 3 | configuração inválida |
| 4 | identidade ou segredo mestre ausente/ilegível, `state_dir`/`agent.lock` inutilizável, ou `init` recusando substituir o segredo |
| 5 | store de organização não abre |
| 6 | certificado raiz do SERVER inutilizável |
| 7 | configuração da fonte de tempo inválida |
| 8 | outra instância já usa o `state_dir` (trava `agent.lock`) |
| 9–13 | somente `enroll`: 9 já inscrito, 10 token recusado, 11 rede/servidor indisponível, 12 pedido recusado ou resposta inválida, 13 servidor não confiável (ver `agent-enroll.md`) |

### Logs

Uma linha JSON por evento em **stderr** (`ts_ms`, `level`, `event` + campos tipados). O gerenciador de serviço coleta (journal do systemd). A API de log só aceita nome de evento estático e valores numéricos/booleanos/curtos (≤200 caracteres); chaves, tokens, payloads e `Debug` de erros nunca são passados. Eventos: `agent_started`, `sync_completed`, `sync_unavailable`, `sync_restored`, `organization_service_stopped`, `stop_signal_received`, `shutdown_started`, `shutdown_grace_exceeded`, `shutdown_complete`, `config_invalid`, `config_valid`, `agent_failed`, `init_complete`, `init_failed`. Rotação, arquivo de log e níveis configuráveis não foram implementados.

## Serviço de desenvolvimento

### Linux (systemd)

```ini
# /etc/systemd/system/tarantula-agent.service  (modelo de desenvolvimento)
[Unit]
Description=Tarantula AGENT (desenvolvimento)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=tarantula-agent
Group=tarantula-agent
ExecStartPre=/usr/local/bin/tarantula-agent check --config /etc/tarantula-agent/agent.toml
ExecStart=/usr/local/bin/tarantula-agent run --config /etc/tarantula-agent/agent.toml
LoadCredentialEncrypted=tarantula-agent-master-key:/etc/tarantula-agent/master-key.cred
StateDirectory=tarantula-agent
StateDirectoryMode=0700
KillSignal=SIGTERM
TimeoutStopSec=30
Restart=on-failure
RestartSec=5
# Configuração/identidade/store/raiz/tempo inválidos não melhoram sozinhos: não reiniciar em laço.
RestartPreventExitStatus=2 3 4 5 6 7 8
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes

[Install]
WantedBy=multi-user.target
```

Criação da credencial (32 bytes aleatórios): `head -c 32 /dev/urandom | systemd-creds encrypt --name=tarantula-agent-master-key - /etc/tarantula-agent/master-key.cred`. **Não executado**: este modelo não foi carregado por um systemd real (o ambiente de teste não tem systemd).

### Windows

`run` roda em primeiro plano e já trata Ctrl+C, Ctrl+Break, fechamento de console e desligamento do sistema. Execute `init` e `run` com a mesma conta (DPAPI). **Serviço SCM (`sc.exe`) não implementado**: exige `StartServiceCtrlDispatcher` e prova com `sc create`, que precisa de elevação e altera configuração do sistema; o ambiente de desenvolvimento não está elevado. Proposta: adotar a crate `windows-service` (MIT/Apache-2.0; não é criptografia nem rede; não está no cache offline atual) ou código sobre `windows-sys` já presente, na tarefa 07, com prova em Windows Server 2025.

## Testes dependentes da plataforma

Casos que só podem ser exercidos com uma capacidade do host (hoje: console anexado ao runner para enviar Ctrl+Break) pulam com aviso por padrão. Com `TARANTULA_TEST_REQUIRE_PLATFORM=1` a ausência da capacidade **falha** o teste (`tests/common::platform_unavailable`). Os negativos de link usam symlink no Unix e junção NTFS no Windows (sem privilégio), então não pulam. Rode `TARANTULA_TEST_REQUIRE_PLATFORM=1 cargo test --workspace --offline` no Windows e `TARANTULA_TEST_REQUIRE_PLATFORM=1` no `tools/agent-linux-test.py` (a variável é repassada pelo runner) em CI/gates.

## Dívida conhecida

Itens da revisão do Sênior aceitos como dívida:

- B4 (fechada na 02-T10/enroll, com uma dívida BAIXA): `validate_enrollment_chain` exige folha + intermediária, encadeamento por nome e assinatura, EKU `clientAuth`, CA/`keyCertSign`/`pathlen` dos emissores e `CN`/SAN da folha iguais ao `instance_id`, antes de instalar e de descartar a chave pendente. Por decisão do Gerente (opção b) o AGENT não recebe a raiz gerenciada; resta a dívida BAIXA "pino opcional da raiz ou intermediária gerenciada (SHA-256 exibido pelo assistente 02-T17)" — ver `agent-enroll.md`.
- Token de inscrição no Windows: `--token-file` não verifica a ACL do arquivo (só a permissão Unix); recomendado `--token-stdin` e apagar o arquivo. Dívida a tratar com o instalador/ACLs na OND-07.
- B5: no Windows não há a comparação de identidade do arquivo entre `lstat` e `open`, e `FILE_FLAG_OPEN_REPARSE_POINT` protege só o último componente (junção trocada no diretório pai é seguida). O AEAD limita o dano a negação de serviço; ACLs ficam com a OND-07.
- B7: `main.rs` deixa o `Runtime` cair pelo `drop`, que espera tarefas bloqueantes (consulta NTS travada atrasa a saída; usar `shutdown_timeout`); após o primeiro sinal, um segundo SIGINT não força a saída (a carência de 10 s limita).
- B8: `MasterKeyProvider` permanece vivo durante todo o `run` (poderia ser solto após derivar as chaves); rótulo de salt `org-key-salt` reaproveitado para a chave de identidade (sem impacto de segurança: o `info` é distinto).
- Segredo mestre: gerado localmente no `init` e nunca trafega (DEC-125, emenda de DEC-079).
- Windows: ACL do `state_dir` não é definida (instalador, OND-07); o dono do `state_dir` não é verificado no Unix.
- Sem rotação/arquivo de log; sem `enroll`/`status`/`diag`; serviço SCM não implementado.
- Corrida `lstat`→`open` coberta só pela comparação `dev/ino`, sem teste determinístico.
- Reinício por falha de serviço de organização sem teste de laço completo (apenas a função de recuo).
- A `binding_revision` vem da configuração até o 02-T12.

## Provas e limites

Executado no Windows: todos os testes de `agent_process.rs` (inclui `kill`/`TerminateProcess` durante a sincronização com SERVER que nunca confirma, reinício com entrega dos mesmos IDs, Ctrl+Break real com saída 0, SERVER inacessível, store inutilizável, identidade ausente, `init`) e os testes de `config.rs` (inclui junção NTFS). Executado no Linux (Podman, `tools/agent-linux-test.py`): os mesmos com SIGTERM e `CREDENTIALS_DIRECTORY` no formato systemd, mais os modos Unix.

Não executado: systemd real, serviço Windows, reinício do host, Linux nativo sem WSL, ensaio de 30 dias; o reinício automático após falha de serviço de organização (recuo testado só como função pura); a ligação da `binding_revision` da configuração ao scheduler (exige NTS autenticado, fora do laboratório); `Ctrl+C` isolado (apenas Ctrl+Break foi emitido nos testes).
