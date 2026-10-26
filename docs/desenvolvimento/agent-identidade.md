# Identidade do AGENT: chave, CSR e armazenamento protegido (02-T10)

Código: `Tarantula-AGENT/src/csr.rs` (chave e CSR), `src/identity.rs` (armazenamento selado e estados), `src/key_provider.rs` (`identity_seal_key`). Testes: `Tarantula-AGENT/tests/identity.rs` e testes unitários de `csr.rs`.

## Decisão técnica proposta (para registrar como DEC técnica pelo Gerente)

**Algoritmo da identidade do AGENT: ECDSA P-256 com SHA-256**, chave gerada pelo `ring` no próprio AGENT e CSR PKCS#10 (RFC 2986) assinado por essa chave (prova de posse). Motivos: é o padrão conservador do roadmap (seção 3.2), já é o algoritmo listado primeiro nas propostas (SDD-002), é aceito pelo rustls/tonic em uso e não exige crate nova (o `ring` já está no lockfile). O CSR não pede extensões (`attributes` vazio); o assunto é apenas um rótulo de diagnóstico (`agent:<id>`, ASCII, até 64) que o SERVER deve ignorar: assunto, SAN e EKU são definidos só pelo SERVER (P-20/roadmap). Ed25519 continua permitido pelo roadmap para o SERVER aceitar, mas o AGENT não o gera.

## Armazenamento protegido

A chave privada nunca sai do AGENT e não existe em claro em disco, argv, ambiente ou log (a proteção de memória é parcial, ver "Cópias em memória"). Ela é selada com AES-256-GCM sob uma chave derivada (HKDF) do **segredo mestre da instância**, que já é protegido pela plataforma:

- Windows: segredo mestre cifrado por DPAPI (contexto da conta do serviço), arquivo `master-key.dpapi` criado uma única vez por `identity::init_master_key`.
- Linux: credencial systemd `tarantula-agent-master-key` (`LoadCredentialEncrypted=`), lida por `from_systemd_credentials`; o AGENT não a cria.

`load_master_key` nunca cria nem substitui o segredo: perda do segredo é falha visível, não motivo para gerar outro e deixar os spools ilegíveis.

Arquivos em `<state>/identity/` (diretório 0700 no Unix):

| Arquivo | Conteúdo selado | Quando existe |
|---|---|---|
| `identity.pending` | chave PKCS#8 | entre `begin_enrollment` e `install_certificate` |
| `identity.installed` | cadeia PEM + chave PKCS#8 | após a instalação |

Formato: `TAI1 | tipo | nonce(12, aleatório) | cifra+tag`; AAD = rótulo, tipo e `agent_instance_id`. Portanto uma cópia para outra instância/organização, para outro slot ou sob outro segredo mestre não abre (`Unreadable`).

Estados e quedas: `begin_enrollment` é idempotente (reutiliza a chave pendente; o SERVER vê sempre a mesma chave pública). `install_certificate` só aceita cadeia válida (1 a 8 certificados, até 64 KiB; folha não-CA com `clientAuth`; cada certificado assinado pelo seguinte, que é CA dentro do `pathlen`; ver `agent-enroll.md`) cuja folha certifica a chave pendente; grava a instalada sem substituir nada (`hard_link`) e só depois remove a pendente. Queda entre as duas etapas: na abertura, a instalada vence depois de provar que abre. Reaplicar a mesma resposta é idempotente; outra folha é recusada (`AlreadyEnrolled`). Chave pendente ou instalada corrompida nunca é substituída em silêncio.

Leitura segura: recusa symlink, tipo inesperado, arquivo > 128 KiB e (Unix) permissão de grupo/outros; compara `dev/ino` entre `lstat` e o arquivo aberto; no Windows abre sem seguir reparse point. Escrita: temporário `create_new` modo 0600 → `fsync` → `hard_link` (nunca substitui) → `fsync` do diretório.

## Cópias em memória (zeroização parcial)

Os buffers que o código do AGENT controla são `Zeroizing` (PKCS#8 devolvido por `generate_pkcs8`, resultado de `unseal`, PEM da chave de `pem_encode`, `ClientTlsIdentity.private_key_pem`, texto claro montado em `install_certificate`; a cópia de trabalho de `seal` é zerada à mão). **Existem cópias que não são zeradas e estão fora do controle desta camada**: o `Document` PKCS#8 criado pelo `ring` (descartado sem zerar) e o par `EcdsaKeyPair` e a chave expandida mantidos pelo `ring`; o `Identity::from_pem` do tonic copia o PEM da chave para buffers próprios e o rustls guarda a chave analisada pelo tempo de vida da conexão; o `Vec` intermediário de `to_vec()` em `read_regular` contém só texto cifrado. O processo, portanto, não oferece garantia contra leitura de memória (dump, swap, núcleo) por quem já controla a conta do serviço; a mitigação é o isolamento do processo/conta e `RLIMIT_CORE`/swap criptografado do host (OND-07), não a zeroização.

## Dependências (política P-01)

| Crate | Versão | Licença | Situação | Transitivas novas | Motivo |
|---|---|---|---|---|---|
| `x509-parser` | `=0.18.1` | MIT OR Apache-2.0 | **já no lockfile** (via `rkik-nts`); agora dependência direta, recursos padrão | nenhuma | ler a folha emitida (SPKI, validade, CA) e, nos testes, o CSR |
| `serde` (derive) | `=1.0.229` | MIT OR Apache-2.0 | já no lockfile | nenhuma | configuração (T11) |
| `serde_json` | `=1.0.154` | MIT OR Apache-2.0 | já no lockfile | nenhuma | logs estruturados (T11) |
| `toml` | `=1.1.4+spec-1.1.0` (`std`, `serde`, `parse`) | MIT OR Apache-2.0 | **nova** | `toml_datetime 1.1.1`, `toml_parser 1.1.3`, `serde_spanned 1.1.1`, `winnow 1.0.4` (todas MIT OR Apache-2.0 / MIT; `toml_writer` e `indexmap` aparecem no lockfile por recurso inativo) | configuração TOML (T11) |

Nenhuma crate de criptografia ou rede nova (`ring`, `x509-parser` e `rustls` já existiam). O recurso `signal` do `tokio` (já dependência) acrescenta apenas código do próprio tokio. O `Cargo.lock` foi alterado de forma estritamente aditiva: o resolvedor offline também tentou rebaixar `wasm-bindgen`/`js-sys` (versões ausentes do cache local); esses blocos foram restaurados aos do baseline.

## Provas e limites

- Executado no Windows: testes unitários e `tests/identity.rs` (inclui round-trip DPAPI do segredo mestre, PKI descartável via OpenSSL, `openssl req -verify` do CSR e handshake mTLS tonic com a identidade P-256 gerada, mais recusa de cliente sem certificado).
- Executado no Linux (Podman, `tools/agent-linux-test.py`): os mesmos testes mais permissões 0600/0700, symlink de diretório e de arquivo.
- Não executado: Linux nativo com `systemd-creds` real; ACLs de diretório do Windows (instalador, OND-07); a corrida `lstat`→`open` (a comparação `dev/ino` é defesa em profundidade sem teste determinístico); a renovação e o reenrollment (02-T12). O comando `enroll` de ponta a ponta contra o SERVER real está em `agent-enroll.md`.
