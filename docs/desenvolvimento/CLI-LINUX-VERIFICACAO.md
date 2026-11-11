# CLI `tarantula`: verificação da rodada Linux (06-T4)

O código `cfg(unix)` da crate `tarantula-cli` (armazenamento em arquivo `0600`/diretório `0700`, `--token-file`, `--secret-file`, `--secret-out`, `systemd-creds`) **nunca foi compilado nem executado**: o desenvolvimento foi em Windows e o alvo `x86_64-unknown-linux-gnu` não está instalado (instalá-lo usa rede de pacotes). Esta lista é o que a rodada Linux (WSL ou contêiner com Rust, ou o laboratório de homologação, [AMBIENTE-HOMOLOGACAO](AMBIENTE-HOMOLOGACAO.md)) executa **antes do aceite**. Nada abaixo foi executado até a data do commit que a introduziu; cada item vira "executado" só com a saída literal registrada no relatório da rodada e na seção "Revisão do Sênior (CLI2)" de [06-T4-cli](../arquitetura/ond06/06-T4-cli.md).

Convenções: `cd Tarantula-SERVER`; `T=C:/tarantula-target-linux` (um `CARGO_TARGET_DIR` próprio); Bash. O teste de processo (`binary.rs`) e os de arquivo precisam de loopback e de diretório temporário gravável.

## 1. Compila e passa no lint do alvo Linux

```
export CARGO_TARGET_DIR=$T
cargo clippy -p tarantula-cli --all-targets --offline -- -D warnings
```
Esperado: 0 avisos. É a primeira vez que `#[cfg(unix)]` de `store.rs` (`check_dir`, `ensure_private_dir`, `sync_dir`, `read_file`, `systemd_creds`), `app.rs` (`create_new_private`) e de `tests/` entra no compilador. Erro de compilação aqui é esperado como possível: corrija na própria rodada e registre.

## 2. Testes da crate (todos, incluindo os `cfg(unix)`)

```
cargo test -p tarantula-cli --offline --lib --test offline --test download --test binary --test schemas --test coverage
```
(`live.rs` precisa do banco descartável: `python -X utf8 tools/verificar.py run --suites cli/live`.) Esperado: tudo passa; os `cfg(unix)` que **só rodam aqui**:

| Teste | O que prova |
|---|---|
| `store::tests::the_file_store_is_born_private_and_a_wide_mode_is_refused` | arquivo `0600`, diretório `0700`; `0644` recusado (controle positivo: `0600` lido); diretório `0755` recusado ao gravar |
| `store::tests::a_secret_file_is_refused_when_wide_or_a_link_and_a_linked_config_dir_is_refused` | symlink **de arquivo** e symlink **de diretório** recusados (nada gravado atrás do link); `0644` recusado; `0600` e `0400` aceitos |
| `offline::the_secret_destination_is_reserved_before_the_request_and_never_left_behind` (trechos `cfg(unix)`) | symlink **quebrado** em `--secret-out` ⇒ 3 sem enviar nada e sem criar o alvo; arquivo novo com modo `0600` |
| `binary::the_secret_never_shows_in_the_command_line_of_the_running_process` (ramo `/proc/<pid>/cmdline`) | o token por `--token-stdin` não aparece na linha de comando; **controle positivo**: um `sh -c 'sleep 8; exit 0' aux SEGREDO` o expõe e o mesmo observador o acha (o `exit 0` impede o `exec` do `sleep`, que apagaria o segredo do `cmdline`: achado da leitura, versão anterior usava um comentário) |

## 3. `umask`: o armazenamento nasce privado mesmo com máscara frouxa e com restritiva

```
(umask 000; cargo test -p tarantula-cli --offline --lib -- the_file_store_is_born_private)
(umask 077; cargo test -p tarantula-cli --offline --lib -- the_file_store_is_born_private)
(umask 000; cargo test -p tarantula-cli --offline --test offline -- the_secret_destination)
```
Esperado: passa nos três (a `umask` só pode **reduzir** o modo pedido, nunca alargar: `0600`/`0700`; o `--secret-out` fica `0600` com `umask 000`). Um `umask` que removesse o bit de dono (p. ex. `0277`) deixaria o diretório sem escrita: a CLI falha com mensagem, não grava largo (conferir à mão uma vez).

## 4. `--token-file` / `--secret-file`: modo e dono (manual, sem rede)

```
export TARANTULA_CONFIG_DIR=$(mktemp -d); chmod 700 "$TARANTULA_CONFIG_DIR"
TARANTULA=$T/debug/tarantula
$TARANTULA profile add t --server http://127.0.0.1:9
TOK="tsa_$(printf '0%.0s' $(seq 64))"   # 64 hex depois de tsa_
f=$(mktemp); printf '%s\n' "$TOK" > "$f"
chmod 644 "$f"; $TARANTULA token store --profile t --token-file "$f"; echo "exit=$?"   # esperado 4 (credential_store_insecure)
chmod 600 "$f"; $TARANTULA token store --profile t --token-file "$f"; echo "exit=$?"   # esperado 0
chmod 400 "$f"; $TARANTULA token store --profile t --token-file "$f"; echo "exit=$?"   # esperado 0
ln -sf "$f" "$f.lnk"; $TARANTULA token store --profile t --token-file "$f.lnk"; echo "exit=$?"   # esperado 4 (symlink recusado)
mkfifo "$f.fifo"; timeout 5 $TARANTULA token store --profile t --token-file "$f.fifo"; echo "exit=$?"   # esperado 3 e NAO trava (O_NONBLOCK)
sudo chown 1:1 "$f"; chmod 600 "$f"; $TARANTULA token store --profile t --token-file "$f"; echo "exit=$?"   # dono OUTRO usuario (uid 1): esperado 4
sudo chown 0:0 "$f"; chmod 400 "$f"; $TARANTULA token store --profile t --token-file "$f"; echo "exit=$?"   # dono root, 0400 (segredo montado): esperado 0
sudo chown 0:0 "$f"; chmod 644 "$f"; $TARANTULA token store --profile t --token-file "$f"; echo "exit=$?"   # root mas modo largo: esperado 4
```
Nota de operação: segredo de Kubernetes montado como volume é um **symlink** (`token -> ..data/token`): a CLI o **recusa** por desenho (`O_NOFOLLOW`); use `subPath` ou copie para um arquivo regular `0400`.

## 5. Varredura de `/proc/<pid>/environ` (o complemento da de `cmdline`)

O contrato (regra 3) proíbe segredo também no ambiente. Com um servidor que não responde (ou o `Fake` do teste de processo) e a CLI viva:

```
# controle positivo: o observador TEM de achar um segredo plantado no ambiente
SECRET=planted-env-secret-$RANDOM
env TARANTULA_PLANTED=$SECRET sleep 8 & pid=$!; sleep 0.3
tr '\0' '\n' < /proc/$pid/environ | grep -c "$SECRET"     # esperado 1
kill $pid
# a CLI com o token por stdin: o token NAO pode estar em environ nem em cmdline
printf '%s\n' "$TOK" | $TARANTULA sites list --server http://127.0.0.1:PORTA_DO_SERVIDOR_QUE_NAO_RESPONDE --token-stdin -o <ORG> --timeout 20 & pid=$!; sleep 1
tr '\0' '\n' < /proc/$pid/environ | grep -c "$TOK"        # esperado 0
tr '\0' ' '  < /proc/$pid/cmdline | grep -c "$TOK"        # esperado 0
kill $pid
```

## 6. `systemd-creds` (perfil com `--credential-store systemd-creds`)

A CLI chama `systemd-creds encrypt|decrypt --user --name=tarantula-cli - -`, sem shell e com `env_clear`.

- **Ubuntu 24.04 (systemd 255): não existe `--user`** (entrou na 256). Esperado: **falha fechada com mensagem clara**, e **nenhum** arquivo de credencial criado (nunca cai em arquivo):
  ```
  $TARANTULA profile add s --server http://127.0.0.1:9 --credential-store systemd-creds
  $TARANTULA token store --profile s --token-file "$f"; echo "exit=$?"   # esperado 3, "systemd-creds falhou (versão sem --user ou serviço indisponível)"
  ls "$TARANTULA_CONFIG_DIR"                                            # esperado: sem credentials.s.cred nem credentials.s.json
  ```
- **Ubuntu 26.04 (systemd com `--user`)**: ida e volta e recusa com outro nome:
  ```
  $TARANTULA token store --profile s --token-file "$f"; echo "exit=$?"   # esperado 0; credentials.s.cred existe, modo 0600, sem o token em claro (grep -c "$TOK" = 0)
  $TARANTULA doctor --profile s                                         # esperado: credential/store_permissions ok (o decrypt leu a credencial de volta)
  systemd-creds decrypt --user --name=outro "$TARANTULA_CONFIG_DIR/credentials.s.cred" -   # esperado: FALHA (o nome gravado é tarantula-cli)
  ```
  **Hipótese a conferir**: o `env_clear` pode remover `HOME`/`XDG_RUNTIME_DIR`, de que o modo `--user` depende para achar a chave do usuário; se a ida e volta falhar por isso, passar só essas duas variáveis (caminhos, não segredo) ao filho e registrar a correção.
- O desfecho que **não pode ocorrer**: perfil `systemd-creds` + falha do binário ⇒ gravar em arquivo em claro. Conferir que o `ls` acima nunca mostra `credentials.s.json`.

## 7. Durabilidade do `rename` (opcional, observável com `strace`)

`write_private` faz `fsync` do arquivo temporário, `rename` e `fsync` do **diretório**:
```
strace -f -e trace=openat,fsync,rename,renameat2 -o /tmp/cli.trace $TARANTULA profile add d --server http://127.0.0.1:9
grep -n "rename\|fsync" /tmp/cli.trace   # esperado: fsync(arquivo) < rename < fsync(diretorio)
```

## 8. Registro

Para cada item: saída literal, versão do kernel/`systemd`/Rust, data. Item que falhar vira correção com teste e entra na seção "Revisão do Sênior (CLI2)" do [06-T4-cli](../arquitetura/ond06/06-T4-cli.md); item não executado continua "não executado". Só depois a CLI conta como validada em Linux.
