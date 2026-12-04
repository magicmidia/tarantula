# Serviço do Windows (SCM) para AGENT e SERVER (OND-07, trilha A5)

Parte do CONTRATO-OND-03/OND-07. Fecha a lacuna "AGENT e SERVER não rodam como serviço do Windows" (DEC-018/040/123, DEC-126 #2). Uso para o operador: `docs/operacao/instalacao.md`, seção "Serviço do Windows (SCM)".

## O que entrou

| Arquivo | O que |
|---|---|
| `Tarantula-SERVER/crates/winsvc/` (novo crate `tarantula-winsvc`, membro do workspace) | Só Windows (`#![cfg(windows)]`; vazio no Linux). `args` (parse de `service <verbo>` e `--service`), `service` (install/uninstall/start/stop/status/`run_once` sobre `windows-service`), `dispatcher` (ServiceMain, Stop/Shutdown → um canal de parada, checkpoint), `acl` (SIDs binários, DACL/dono/pai/executável), `logging` (stderr/stdout → arquivo; Event Log), `envfile` (CHAVE=VALOR do SERVER). |
| `Tarantula-AGENT/src/winservice.rs`, `main.rs` | `tarantula-agent service install\|uninstall\|start\|stop\|status\|init\|enroll` e `run --service`. `run` ganhou `StopSource` (`Signals` ou `Service`): o pedido do SCM chega ao **mesmo `watch` de parada** do Ctrl+C/SIGTERM. Saída `14` = ACL recusada. |
| `Tarantula-SERVER/src/winservice.rs`, `main.rs` | `tarantula-server service install\|uninstall\|start\|stop\|status` e `serve --service --env-file F --data-dir D`. `main` deixou de ser `#[tokio::main]` (`block_on_run`) para o ambiente ser carregado antes do runtime; `shutdown_signal` ganhou a parada do SCM. Fora do serviço o comportamento é o mesmo. |
| `Cargo.toml`, `Cargo.lock`, `deny.toml`, `Tarantula-*/Cargo.toml` | Dependências abaixo; `clarify` de licença do novo crate. |
| `docs/operacao/instalacao.md`, `docs/desenvolvimento/agent-servico.md` | Seção Windows. |

Conta: `NT SERVICE\<nome>` por padrão (`--account` aceita outra conta embutida/gMSA, nunca senha). Reinício em falha: 30 s, 2 min, 10 min (último repetido), reset em 1 dia, vale também para saída com erro.

### Regra de ACL (revisão do Sênior, M1–M3)

- **Dono e criação (M1).** O diretório de estado/dados é criado pelo `install` com `CreateDirectoryW` e `SECURITY_ATTRIBUTES` (`O:BA D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;<SID do serviço>)`): nunca existe herdado nem com dono errado. Caminho existente só é aceito com dono SYSTEM/Administradores e, sendo diretório, **vazio**; arquivos (configuração do AGENT, `--env-file` do SERVER) recebem a mesma DACL protegida. O pai não pode dar a não-administradores exclusão do filho, `DELETE`, `WRITE_DAC`, `WRITE_OWNER` nem `GENERIC_ALL` (criar subpastas, como o `C:\ProgramData` permite, não conta; ACEs só de herança são ignoradas no pai). No arranque: DACL protegida e só SYSTEM/Administradores/serviço, **dono** em {SYSTEM, Administradores, serviço} (`OWNER_SECURITY_INFORMATION`) e pai seguro, para o diretório e para o arquivo (configuração / env-file).
- **SID do próprio serviço (M2).** Sempre `NT SERVICE\<nome>` (`LookupAccountNameW`), nunca o da conta (`LocalService`, gMSA...); o token de um serviço com SID `Unrestricted` carrega o SID do serviço. Os ACEs são lidos da DACL binária (`GetAce`) e comparados com `EqualSid`, não pelo texto SDDL (que troca `S-1-5-19` por `LS`). Teste: ACE do `LS` é recusado quando só o SID do serviço é confiável.
- **Executável (M3).** O `install` recusa se o executável **ou o diretório dele** dão escrita/exclusão (dados, anexo, EA, atributos, `DELETE`, `DELETE_CHILD`, `WRITE_DAC`, `WRITE_OWNER`, `GENERIC_WRITE/ALL`) a alguém fora de {SYSTEM, Administradores, TrustedInstaller}; leitura/execução de `Users` passa (Program Files).
- **Diretórios do SERVER (aviso).** `TARANTULA_PKI_DIR` e `TARANTULA_ARTIFACT_DIR` do `--env-file` precisam ser absolutos e **dentro de `--data-dir`**: o `install` recusa e o arranque confere (saída `14`). Ausentes são aceitos (o padrão relativo cairia no diretório do sistema e falharia fechado).

### `service enroll` (AGENT)

`service enroll` inicia o serviço uma vez com o argumento de partida `--enroll`; o corpo, já como `NT SERVICE\<nome>` (DPAPI), lê o token de `<state_dir>\enroll.token` (o operador, Administrador, o coloca ali; o diretório é protegido), chama o mesmo `enroll_command` do primeiro plano (`TokenSource::File`) e **apaga o arquivo depois da tentativa**, com sucesso ou não. O token nunca é argumento (de partida ou de linha de comando). `service init` usa o mesmo mecanismo (`--init-master-key`).

## Relatório de dependência (P-01, download autorizado pelo dono em 04/12/2026)

| Crate | Versão (fixada `=`) | Licença | Checksum do `Cargo.lock` | Para quê |
|---|---|---|---|---|
| `windows-service` | `=0.8.1` | MIT OR Apache-2.0 | `857224b3b211c6f3616921f081ee54721ee3ad2ace2fac6a6337e032f7b4dcf2` | ServiceMain/controles/configuração do SCM (DEC-126 #2) |
| `widestring` | `1.2.1` (transitiva de `windows-service`) | MIT OR Apache-2.0 | `72069c3113ab32ab29e5584db3c6ec55d416895e60715417b5b883a357c3e471` | strings UTF-16 do SCM |

Só essas duas entram no lockfile (mais o pacote do workspace `tarantula-winsvc`); `bitflags` e `windows-sys 0.61.2` já estavam. `windows-sys` ganhou só features no crate novo. Efeito colateral do re-resolve: 3 entradas do `Cargo.lock` (`socket2`/`rustix`/`tempfile`, só Windows) passaram de `windows-sys 0.52.0` para `0.61.2`. `cargo deny --offline check licenses bans sources`: ok. `check advisories` falha por pacotes que não são os novos (`chrono`, `lettre`, `url`...; banco local mais novo que o baseline), sem menção a `windows-service`/`widestring`. `cargo audit`: não executado.

## Provado e não provado

**Executado (Windows 11 Pro 10.0.26300, não elevado):** `cargo test -p tarantula-winsvc --offline`: 13 passam (parse; DACL; regras sobre SIDs binários com `LS`; executável/pai; diretório não vazio; **criação com dono e DACL e restrição de arquivo em caminhos reais**). `cargo test -p tarantula-agent --bin tarantula-agent`: 2; `-p tarantula-server --bin tarantula-server winservice`: 2. `cargo fmt --all -- --check` e `cargo clippy --workspace --all-targets --offline -- -D warnings` limpos (alvo `x86_64-pc-windows-msvc`, o único instalado). Binários reais: `service status` de serviço inexistente → erro 1060, saída 1; verbo inválido → uso, saída 2; `run --service`/`serve --service` fora do SCM → recusa, saída 1.

**Não executado / impedido:** o ciclo contra o SCM real, o reinício em falha, `service init`/`enroll` de verdade, a criação com dono Administradores e `icacls`: **impedido**, a sessão não é Administrador. Linux (sem alvo instalado), Windows Server 2025 e o SERVER como serviço de verdade (precisa de banco e NATS): sem prova.

### Comando exato para o dono (PowerShell elevado)

O binário precisa estar num diretório que só Administradores gravam: o `install` recusa `C:\tarantula-target-*` (herda escrita de `Authenticated Users`).

```powershell
$src = 'C:\tarantula-target-a5\debug\tarantula-agent.exe'   # ajuste ao seu CARGO_TARGET_DIR
$bin = 'C:\Program Files\TarantulaLab-A5'; New-Item -ItemType Directory -Force $bin | Out-Null
Copy-Item $src "$bin\tarantula-agent.exe"; $exe = "$bin\tarantula-agent.exe"
$lab = 'C:\ProgramData\TarantulaLab-A5'; New-Item -ItemType Directory -Force $lab | Out-Null   # o state_dir NÃO é criado aqui
'x' | Set-Content "$lab\ca.pem"
@"
[agent]
instance_id = "00112233445566778899aabbccddeeff"
state_dir = '$lab\state'
[server]
uri = "https://server.example:7443"
name = "server.example"
root_certificate = '$lab\ca.pem'
[time]
nts_ke_server = "time.example"
source_uncertainty_ms = 50
[[organizations]]
id = "org-a"
binding_revision = 1
"@ | Set-Content "$lab\agent.toml"
icacls "$lab\agent.toml" /setowner Administrators        # a configuração tem de ser de dono Administradores
& $exe check --config "$lab\agent.toml"
& $exe service install --name tarantula-agent-teste --config "$lab\agent.toml"
icacls "$lab\state"; icacls "$lab\agent.toml"            # esperado: só SYSTEM, Administradores e NT SERVICE\tarantula-agent-teste, sem herdados; dono BUILTIN\Administrators
& $exe service status --name tarantula-agent-teste
& $exe service init   --name tarantula-agent-teste       # cria master-key.dpapi como a conta do serviço
'TARENR_naoexiste' | Set-Content "$lab\state\enroll.token"
& $exe service enroll --name tarantula-agent-teste       # esperado: recusa (servidor inexistente/token inválido); Test-Path "$lab\state\enroll.token" = False
& $exe service start  --name tarantula-agent-teste; Get-Content "$lab\state\service.log" -Tail 5
& $exe service stop   --name tarantula-agent-teste       # esperado: stop_signal_received signal=SCM_STOP e parada limpa
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='tarantula-agent-teste'} -MaxEvents 5
icacls "$lab\state" /grant 'BUILTIN\Users:(R)'           # estraga de propósito
& $exe service start  --name tarantula-agent-teste       # esperado: falha, saída 14 (ACL recusada)
sc.exe qfailure tarantula-agent-teste                    # esperado: reinício 30000/120000/600000
& $exe service uninstall --name tarantula-agent-teste
Remove-Item -Recurse -Force $lab, $bin
# Recusas esperadas do install (cada uma ANTES de criar o serviço): binário em C:\tarantula-target-*, state_dir existente não vazio,
# configuração de dono que não é Administradores.
```

## Dívidas e decisões para o Gerente

1. `time reset-anchor` também abre o segredo mestre e continua sem atalho `service ...`.
2. `serve --service` carrega o `--env-file` com `set_var` antes do runtime (sem `*_FILE`, sem aspas); o SERVER no Windows segue só em loopback. Provar o SERVER como serviço exige banco/NATS descartáveis. Só `TARANTULA_PKI_DIR` e `TARANTULA_ARTIFACT_DIR` são conferidos como "dentro de `--data-dir`"; outros diretórios graváveis (ex.: `TARANTULA_GIT_EXPORT_DIR`) ficam por conta do operador.
3. Event Log sem arquivo de mensagens (texto como "string de inserção"); log em arquivo com uma geração de rotação (10 MiB). `Running` é informado assim que o corpo começa.
4. `.msi` continua pendente (EULA do WiX, DEC-133). Mudar `state_dir`/`data-dir` na configuração exige `service uninstall`/`install` (o arranque recusa até lá).
5. O proprietário do arquivo de configuração/env tem de ser Administradores antes do `install` (`icacls <arquivo> /setowner Administrators`): o `install` recusa em vez de tomar a posse.
