# Regeneração do protobuf em Linux (02-T8, 03-T11)

O `protoc` vendorizado (`protoc-bin-vendored`) aborta no Windows deste ambiente. Os bindings prost/tonic de `Tarantula-SERVER/protocol/agent_session.proto` (canal de controle) e de `artifact.proto` (canal de artefatos, 03-T11) são versionados em `Tarantula-SERVER/crates/contracts/src/generated/tarantula.agent.v1.rs` e `tarantula.artifact.v1.rs`. A ferramenta `tools/gen-proto.py` regenera e confere os dois dentro de um contêiner Linux, sem exigir `protoc` no host.

## Uso

Da raiz do repositório (Windows ou Linux, com Podman e o build offline já feito uma vez):

```text
python -X utf8 tools/gen-proto.py check      # sai com 1 se binding != gerado ou selo desatualizado
python -X utf8 tools/gen-proto.py generate   # regrava o binding e o selo
```

Depois de alterar o `.proto`: `generate`, revisar o diff do binding, `cargo test -p tarantula-agent --offline --test proto_in_sync` e versionar `.proto`, binding e `GENERATED.sha256` juntos.

## Como funciona

- Imagem: `docker.io/library/rust:1.97.1-bookworm` (já presente localmente; `--pull=never`). Contêiner com `--network none`: nada é baixado.
- Entrada: Cargo.toml e Cargo.lock da raiz, `Tarantula-SERVER` e `Tarantula-AGENT` (sem `target`/`provas`), enviados por stdin como tar em memória, com fim de linha normalizado para LF. O contêiner nunca escreve no repositório.
- Registro de crates: `~/.cargo/registry` (ou `$CARGO_HOME`) montado somente-leitura; o índice é copiado para o contêiner e o cache `.crate` é lido por link simbólico. `cargo run --offline --locked`, portanto o lockfile governa as versões (Tonic/tonic-prost-build 0.14.6, Prost 0.14.4, protoc vendorizado 3.3.0).
- O binding existente é truncado na cópia antes de compilar, para que um binding quebrado não impeça a regeneração; a saída (stdout) é o arquivo gerado.
- `check` compara o gerado com o versionado (ambos em LF) e mostra o diff unificado.
- Cada contrato tem o seu selo: `GENERATED.sha256` (controle) e `GENERATED_ARTIFACT.sha256` (artefatos), SHA-256 (LF) do `.proto` e do binding que passaram juntos pela ferramenta. Um só contêiner gera os dois (o stdout é um tar).

## Teste sem protoc

`Tarantula-AGENT/tests/proto_in_sync.rs` e `artifacts_proto_in_sync.rs` recalculam os hashes de cada contrato e falha se diferirem do selo (edição do `.proto` ou do binding sem regenerar). Roda em `cargo test` em qualquer SO. Ele não substitui o `check`, que é a prova de igualdade byte a byte e depende de Podman.

## Estado verificado

Na primeira execução (23/10/2026) o binding versionado **divergia** do gerado: três comentários e os derives `Eq, Hash` em `ServerFrame`, `server_frame::Body` e `SessionAccepted` tinham sido ajustados à mão. O binding foi regenerado (o workspace compila sem esses derives). Edições manuais do binding deixam de ser aceitas.

## Limites

Exige o motor Podman ativo e a imagem local; o cache de crates do host precisa conter as dependências de `proto-gen` (build offline prévio). Não foi executado em Linux nativo sem WSL.
