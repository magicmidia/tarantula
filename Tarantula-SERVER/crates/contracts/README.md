# Tarantula contracts

Este crate é a origem compartilhada dos bindings Rust do SERVER e do AGENT. O schema canônico fica em `../../protocol/agent_session.proto`; os bindings gerados ficam em `src/generated/tarantula.agent.v1.rs` e são versionados para que builds comuns não precisem executar `protoc`.

Após alterar o `.proto`, regenere os bindings com:

```text
cargo run -p tarantula-contracts --features proto-gen --bin regenerate-proto
```

Faça essa regeneração no ambiente Linux Rust do Podman/WSL usado pelo projeto e valide o diff junto com o schema. O binário `protoc` vendorizado no Windows deste ambiente falha ao iniciar com erro de relocação de DLL; builds Windows do produto não dependem dele.

Versões da geração atual: Tonic/tonic-prost/tonic-prost-build 0.14.6 e Prost 0.14.4. Os bindings não implementam a sessão: TLS/mTLS, validação de identidade/vínculo, autorização, persistência central e emissão de recibos ainda precisam ser integrados ao SERVER e AGENT.
