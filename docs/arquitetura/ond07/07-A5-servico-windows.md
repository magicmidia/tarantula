# Serviço do Windows (SCM) para AGENT e SERVER (OND-07, trilha A5)

Parte do CONTRATO-OND-03/OND-07. Fecha a lacuna "AGENT e SERVER não rodam como serviço do Windows" (DEC-018/040/123, DEC-126 #2). Uso para o operador: `docs/operacao/instalacao.md`, seção "Serviço do Windows (SCM)".

## O que entrou

| Arquivo | O que |
|---|---|
| `Tarantula-SERVER/crates/winsvc/` (novo crate `tarantula-winsvc`, membro do workspace) | Só Windows (`#![cfg(windows)]`; vazio no Linux). `args` (parse de `service <verbo>` e `--service`), `service` (install/uninstall/start/stop/status/init sobre `windows-service`), `dispatcher` (ServiceMain, Stop/Shutdown → um canal de parada, checkpoint), `acl` (DACL protegida, verificação), `logging` (stderr/stdout → arquivo; Event Log), `envfile` (CHAVE=VALOR do SERVER). |
| `Tarantula-AGENT/src/winservice.rs`, `main.rs` | `tarantula-agent service install\|uninstall\|start\|stop\|status\|init` e `run --service`. `run` ganhou `StopSource` (`Signals` ou `Service`): o pedido do SCM chega ao **mesmo `watch` de parada** que o Ctrl+C/SIGTERM. Saída `14` = ACL do `state_dir` recusada. |
| `Tarantula-SERVER/src/winservice.rs`, `main.rs` | `tarantula-server service install\|uninstall\|start\|stop\|status` e `serve --service --env-file F --data-dir D`. `main` deixou de ser `#[tokio::main]` (agora `block_on_run`) para o ambiente ser carregado antes do runtime; `shutdown_signal` ganhou a parada do SCM (`SERVICE_STOP`). Comportamento fora do serviço inalterado. |
| `Cargo.toml`, `Cargo.lock`, `deny.toml`, `Tarantula-*/Cargo.toml` | Dependências abaixo; `clarify` de licença do novo crate (igual aos outros seis). |
| `docs/operacao/instalacao.md`, `docs/desenvolvimento/agent-servico.md` | Seção Windows. |

Conta: `NT SERVICE\<nome>` por padrão (`--account` aceita outra conta embutida/gMSA, nunca senha). Reinício em falha pelo SCM: 30 s, 2 min, 10 min (último repetido), reset em 1 dia, vale também para saída com erro. ACL: `D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;<SID da conta>)` aplicada no `install` (se falhar, o serviço é removido) e conferida em todo arranque (todo ACE de permissão precisa ser SYSTEM, Administradores ou o usuário do token; DACL ausente ou herdada recusa).

## Relatório de dependência (P-01, download autorizado pelo dono em 04/12/2026)

| Crate | Versão (fixada `=`) | Licença | Checksum do `Cargo.lock` | Para quê |
|---|---|---|---|---|
| `windows-service` | `=0.8.1` | MIT OR Apache-2.0 | `857224b3b211c6f3616921f081ee54721ee3ad2ace2fac6a6337e032f7b4dcf2` | ServiceMain/controles/configuração do SCM (DEC-126 #2) |
| `widestring` | `1.2.1` (transitiva de `windows-service`; sem ponto de fixação próprio) | MIT OR Apache-2.0 | `72069c3113ab32ab29e5584db3c6ec55d416895e60715417b5b883a357c3e471` | strings UTF-16 do SCM |

Só essas duas entram no lockfile (mais o pacote do próprio workspace `tarantula-winsvc`); o resto da árvore de `windows-service` (`bitflags`, `windows-sys 0.61.2`) já estava. `windows-sys` ganhou apenas features no crate novo (`Security`, `Security_Authorization`, `System_EventLog`, `System_Memory`, `System_Threading`; `Console`, `Storage_FileSystem` já existiam). Obtidas do crates.io pelo cargo (download autorizado), com checksum do índice conferido pelo próprio cargo. Efeito colateral do re-resolve: 3 entradas do `Cargo.lock` (`socket2`/`rustix`/`tempfile`, só Windows) passaram de `windows-sys 0.52.0` para `0.61.2`.

`cargo deny --offline check licenses bans sources`: `bans ok, licenses ok, sources ok`. `cargo deny --offline check advisories`: **falha, mas por pacotes que não são os novos** (`chrono` unmaintained, avisos de `lettre`, `url`, curve25519 etc.; o banco de avisos local é mais novo que o baseline), e nenhuma menção a `windows-service` ou `widestring`; comparar com o baseline da `main` fica com o Gerente. `cargo audit`: o binário existe (`~/.cargo/bin/cargo-audit.exe`), **não executado** (precisa do banco de avisos; o `cargo deny` acima já leu o mesmo banco).

## Provado e não provado

**Executado (Windows 11 Pro 10.0.26300, não elevado):**
- `cargo test -p tarantula-winsvc --offline`: 9 passam (parse dos verbos/flags e `--service`; DACL montada e recusas: terceiro com acesso, DACL herdada, DACL ausente, negação ignorada; nome de serviço; parse do env-file; **ida e volta real**: diretório novo herdado é recusado, `restrict` aplica e `verify` confere).
- `cargo test --offline -p tarantula-agent --bin tarantula-agent`: 2 passam; `cargo test --offline -p tarantula-server --bin tarantula-server winservice`: 1 passa.
- `cargo fmt --all -- --check` ok; `cargo clippy --workspace --all-targets --offline -- -D warnings` limpo (host `x86_64-pc-windows-msvc`, único alvo instalado).
- Binários reais: `service status` de serviço inexistente → `...(os error 1060)` e saída 1; verbo inválido → uso e saída 2; `run --service` / `serve --service` fora do SCM → recusa clara, saída 1 (o dispatcher falha com 1063 sem executar o corpo).

**Não executado / impedido:** o ciclo `install` → `status` → `start` → `stop` → `uninstall` contra o SCM real, o reinício em falha e `icacls` do resultado: **impedido**, a sessão não é Administrador (`IsInRole(Administrator)` = False) e criar serviço exige elevação. **Linux**: o crate é vazio e as dependências estão sob `cfg(windows)`, mas não há alvo Linux instalado para compilar aqui (não executado). **Windows Server 2025** (Core e Desktop Experience): nenhuma prova. SERVER como serviço: nada além do que está acima (precisa de banco/NATS para subir de verdade).

### Comando exato para o dono (PowerShell elevado, na raiz da worktree/checkout, depois de `cargo build -p tarantula-agent`)

```powershell
$exe = 'C:\tarantula-target-a5\debug\tarantula-agent.exe'   # ajuste ao seu CARGO_TARGET_DIR
$lab = 'C:\ProgramData\TarantulaLab-A5'; New-Item -ItemType Directory -Force "$lab\state" | Out-Null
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
& $exe check --config "$lab\agent.toml"
& $exe service install --name tarantula-agent-teste --config "$lab\agent.toml"
icacls "$lab\state"                       # esperado: só SYSTEM, Administradores e NT SERVICE\tarantula-agent-teste, sem herdados
& $exe service status --name tarantula-agent-teste
& $exe service init   --name tarantula-agent-teste     # cria master-key.dpapi como a conta do serviço
& $exe service start  --name tarantula-agent-teste; Get-Content "$lab\state\service.log" -Tail 5
& $exe service stop   --name tarantula-agent-teste     # esperado: stop_signal_received signal=SCM_STOP e parada limpa
Get-WinEvent -FilterHashtable @{LogName='Application'; ProviderName='tarantula-agent-teste'} -MaxEvents 5
icacls "$lab\state" /grant 'BUILTIN\Users:(R)'         # estraga de propósito
& $exe service start  --name tarantula-agent-teste     # esperado: falha, saída 14 (ACL recusada)
sc.exe qfailure tarantula-agent-teste                  # esperado: reinício 30000/120000/600000
& $exe service uninstall --name tarantula-agent-teste
Remove-Item -Recurse -Force $lab
```

## Dívidas e decisões para o Gerente

1. **`enroll` (e `time reset-anchor`) sob DPAPI por conta.** O segredo mestre abre só na conta que o criou. `service init` resolve a criação (inicia o serviço uma vez com o argumento de partida `--init-master-key`), mas `enroll --token-stdin` ainda precisa rodar **como `NT SERVICE\<nome>`**, o que o operador não consegue fazer pelo prompt. Opções: (a) `service enroll` com o mesmo truque (o token não pode ir em argumento de partida; teria de ser um arquivo no `state_dir` já protegido, apagado depois); (b) conta de serviço comum com senha (`runas`), fora do padrão pedido. **Sem isso o AGENT-serviço não se inscreve no Windows**; recomendo (a) como próxima tarefa.
2. `serve --service` carrega o `--env-file` com `set_var` antes do runtime (sem `*_FILE`, sem aspas); o SERVER no Windows segue só em loopback. Provar o SERVER como serviço exige banco/NATS descartáveis.
3. Event Log sem arquivo de mensagens registrado (texto como "string de inserção"); log em arquivo com uma geração de rotação (10 MiB), sem rotação contínua. `Running` é informado assim que o corpo começa (não há sinal de "pronto").
4. `.msi` continua pendente (EULA do WiX, DEC-133). Reaplicar a ACL ao mudar `state_dir` na configuração exige `service uninstall`/`install` (a verificação do arranque recusa até lá).
