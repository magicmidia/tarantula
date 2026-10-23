# PKI do AGENT — desenho v1.1 (02-T7)

**Estado:** desenho do Gerente, 23/10/2026, revisado pelo Sênior (v1 reprovada por A1–A3 e M1–M9; esta versão incorpora as correções). Fundamenta DEC-089/090/091 (grants e consumo), DEC-123/125 (identidade e segredo mestre do AGENT), DEC-126 (X.509 sem crate nova) e P-20/P-21 (DEC-114). Não autoriza ação em ambiente real.

## 1. Modos (exatamente um por instalação)

| `pki_mode` | Quem emite | Uso |
|---|---|---|
| `external` (DEC-091, mantido) | CA do operador (`TARANTULA_AGENT_CLIENT_CA`); o AGENT apresenta o token no primeiro `AgentHello`. | Instalação com PKI corporativa. |
| `managed` (novo, P-20) | O próprio SERVER, por uma CA intermediária restrita a certificados de cliente de AGENT. | Instalação sem CA corporativa. |

- **Um modo ativo por instalação**, escolhido na configuração; configurar os dois falha fechado na inicialização. Cada grant registra o `pki_mode` da emissão e cada caminho só consome grants do seu modo.
- No modo `managed`, o hello com token serve **somente** para adicionar vínculo a uma identidade que já tem folha gerenciada ativa; nunca para inscrever um certificado novo (a inscrição passa por `/agent/v1/enroll`).
- Trocar de modo exige reenrollment de todos os AGENTs (os certificados do modo anterior deixam de autenticar).
- `binding_mode` (`exclusive`/`shared`) é outra coisa: ver §5.

## 2. Hierarquia, custódia e âncora

- **Raiz offline:** `tarantula-server pki init-root`, numa máquina fora do serviço; ECDSA P-256, validade 10 anos, chave cifrada por senha (argon2id, senha por stdin). A chave da raiz **nunca** entra no processo `serve`, nem em backup do SERVER; o `serve` não tem configuração nem caminho de código que a carregue. A raiz não vai para o repositório de confiança do SO ou do navegador.
- **Intermediária restrita:** `basicConstraints CA:TRUE, pathlen:0` (crítico), `keyUsage keyCertSign` (crítico), `extendedKeyUsage clientAuth`, SKI; validade 3 anos; assinada pela raiz offline (`pki sign-intermediate`, na máquina da raiz). A **âncora de confiança** do handshake (`client_ca_root`) é a **raiz**; o AGENT envia folha + intermediária (a cadeia já fica em `identity.rs`).
- **Custódia da intermediária:** chave em arquivo 0600 no diretório persistente do SERVER, **fora do banco**, cifrada em repouso (AES-256-GCM, AAD = SHA-256 do **SPKI** da intermediária — não do certificado, porque a chave é selada em `init-intermediate`, antes de o certificado existir, e o SPKI é o mesmo antes e depois da importação) sob `TARANTULA_PKI_KEY` (chave dedicada, HKDF com rótulo próprio, verificação de independência de DEC-082 como as demais chaves do SERVER), entregue por systemd-creds, DPAPI ou secret de contêiner (mecanismo da DEC-079). Limite assumido e escrito: **comprometimento do SERVER = comprometimento da autoridade de AGENT**; o cifrar em repouso protege dump/backup/disco, não o processo. Os controles reais são a raiz offline (permite trocar a intermediária sem redistribuir confiança) e a lista de fingerprints aceitos (§5): uma folha forjada a partir de um dump não autentica sem escrita no banco. HSM/TPM fora de escopo.
- **Rotação da intermediária:** começa com pelo menos 180 dias + margem de antecedência do vencimento; `pki status` alerta. As duas intermediárias são aceitas durante a transição. A folha emitida tem `not_after = min(agora + 180 d, not_after da intermediária)` e o SERVER recusa emitir se seu relógio estiver fora da validade da intermediária.
- **Folha do AGENT:** ECDSA P-256 (único algoritmo permitido na v1; Ed25519 fica fora e a divergência do roadmap §3.2 é registrada), chave gerada no AGENT (DEC-123), validade **180 dias** (P-21). Campos definidos **somente pelo SERVER**, nunca copiados do CSR: serial aleatório de 128 bits, não zero, UNIQUE por emissor (nova tentativa em colisão); assunto `CN=agent:<uuid>`; SAN somente `URI:urn:tarantula:agent:<uuid>`; `keyUsage digitalSignature`; `extendedKeyUsage clientAuth`; `basicConstraints CA:FALSE` crítico; SKI e AKI; `not_before` recuado ~1 minuto; nenhuma outra extensão crítica; sem Name Constraints.

## 3. Montagem e verificação do certificado (DEC-126)

DER montado no SERVER com `ring` (assinatura) e a disciplina de `csr.rs`: comprimentos por função única com teto, `INTEGER` positivo mínimo, OIDs fixos, `Validity` em `UTCTime` até 2049, `issuer` como **cópia dos bytes do `subject`** da intermediária, assinatura sobre os bytes exatos do `TBSCertificate`. Antes de sair, todo certificado é verificado com **o mesmo verificador do handshake** (`rustls::server::WebPkiClientVerifier::verify_client_cert` com a âncora em uso e a intermediária); falha aborta a emissão. O CSR é lido por **parser estrito da única forma que o AGENT emite** (SPKI exatamente `P256_SPKI_PREFIX` + 65 bytes, AlgId fixo, sem bytes sobrando, CSR ≤ 4 KiB, prova de posse verificada); `x509-parser` não entra no runtime do SERVER (apenas em testes, como verificador independente). Os testes adicionam `openssl verify -x509_strict`, vetores de referência e adulteração byte a byte, e um handshake tonic/mTLS **real** com folha gerenciada (`server_mtls_e2e`).

## 4. Enrollment — `POST /agent/v1/enroll`

- **Âncora do servidor:** o `enroll` usa exclusivamente `server.root_certificate` do AGENT, sem fallback para as raízes do SO. O certificado do servidor de enrollment é emitido pela **CA do operador** (a decisão da v1.1; a alternativa de usar a raiz gerenciada fica para depois). O assistente da WEB (02-T17) exibe o SHA-256 dessa CA junto com o token para conferência.
- Listener HTTPS **separado** do gRPC mTLS, sem mTLS, bind padrão em loopback (DEC-081), corpo ≤ 16 KiB, `Cache-Control: no-store`, erros em RFC 9457 uniformes (grant inválido/expirado/revogado/usado indistinguíveis). Limite de taxa por endereço do socket (nunca `X-Forwarded-For`), mapa limitado e limite global, **antes** do banco. Ordem de validação: formato do token → CSR e prova de posse → só então o banco. O cabeçalho `Authorization` nunca entra em trace/log. No AGENT o token entra por stdin ou arquivo, nunca por argv.
- **Entrada:** token do grant (256 bits, DEC-089) em `Authorization: Bearer`; CSR PKCS#10 DER; `agent_instance_id` em **campo próprio** da requisição (nunca no CSR). Grant inicial com ID já existente → negado; grant de reenrollment exige o ID da identidade ligada ao grant. Algoritmo/curva fora da lista → 400 `unsupported`. Assunto, SAN e extensões do CSR são ignorados.
- **Efeito atômico (uma transação, função SQL única):** consome o grant, cria/atualiza `agent_identities`, grava o vínculo, persiste o certificado emitido em `agent_certificates` e registra no grant o `consumed_spki_sha256`. A resposta (cadeia folha + intermediária em PEM) só sai **depois** do COMMIT durável.
- **Resposta perdida:** o retry com o mesmo token e a **mesma SPKI** (com nova prova de posse válida, pois a assinatura ECDSA é aleatória) devolve o **DER guardado**, sem reassinar; outra SPKI com o mesmo token é recusada; requisições simultâneas com a mesma SPKI recebem o mesmo certificado.
- Corrida entre dois enrollments com o mesmo grant: um vence; o outro recebe a resposta uniforme de erro.
- Auditoria (sem segredo): `agent.enrolled`, `agent.certificate_issued`, `agent.enrollment_denied`, `agent.certificate_revoked`.

## 5. Modelo de dados e ciclo de vida

- **`agent_certificates` é a autoridade de autenticação:** `cert_sha256` UNIQUE, `spki_sha256`, `der`, `issuer_sha256`, `serial` (UNIQUE por emissor), `not_before`, `not_after`, `status` (`active`/`superseded`/`revoked`), `grant_id`, `pki_mode`. RLS forçada, sem acesso direto do runtime. `resolve_agent_certificate` passa a ler essa tabela (expansão/contração: backfill do modo `external` a partir de `agent_identities.certificate_sha256`, coluna antiga removida só em migração posterior). Sem CRL: só fingerprint conhecido e `active` autentica.
- **Renovação (02-T12):** `RenewalRequest` traz CSR com **chave nova**, diferente de toda SPKI já emitida para a identidade, e só é aceita na sessão autenticada pela folha **mais recente** e ativa, enquanto `now < not_after` e restarem ≤ 60 dias (janela configurável, validade > janela). Na primeira vez que a folha nova é usada, as anteriores passam a `superseded`, são recusadas e o `session_epoch` é incrementado; folha `superseded` apresentada gera auditoria de suspeita de clonagem. Assim o vazamento de chave vira falha visível, não coexistência silenciosa. No AGENT, área `identity.renewing` com troca atômica mantém a folha antiga até a nova ser aceita numa sessão (02-T10/T12).
- **Vencimento e revogação com sessão aberta:** a sessão guarda `cert_sha256`/`not_after`; heartbeat, evento e envio do SERVER recusam após `not_after`. Revogar um único certificado também incrementa `session_epoch`; a sessão cai no próximo frame.
- **Revogação:** por vínculo (DEC-088) e por identidade (`POST .../agents/{id}/revoke`). Em identidade com **mais de um vínculo ativo**, reenrollment e revogação de identidade exigem **administrador global**; o administrador de organização só revoga o próprio vínculo; se o reenrollment ocorrer por grant de organização, os demais vínculos ficam suspensos até cada organização reconfirmar.
- **Vencido/perdido:** reenrollment por novo grant preserva `agent_instance_id` e o spool; novo par de chaves.
- **`binding_mode`:** padrão `exclusive` (P-24); `shared` somente se o grant declarar; **o primeiro grant fixa o modo**, e o grant de outra organização não o altera. Segundo vínculo em identidade exclusiva é recusado.
- **Sessão concorrente (DEC-124):** nova sessão da mesma identidade substitui a anterior com auditoria.
- **Rollback de banco:** restaurar backup anterior a uma revogação ressuscita a folha comprometida (os eventos de auditoria somem junto). Limitação registrada; runbook de restauração exige reaplicar as revogações posteriores ao backup a partir de uma exportação fora do banco (`pki status --export-revoked`); diário append-only reaplicado no boot fica como dívida avaliada na OND-07.

## 6. Modelo de ameaça (resumo)

| Ameaça | Controle |
|---|---|
| MITM na primeira conexão (captura do token) | âncora exclusiva `server.root_certificate` sem fallback; SHA-256 mostrado na WEB; token de uso único |
| Token de grant roubado/replay | uso único atômico, validade curta, só hash no banco, resposta uniforme, limite de taxa antes do banco |
| CSR malicioso (campos, extensões, algoritmo fraco) | parser estrito, só a SPKI é usada, P-256 apenas; assunto/SAN/EKU do SERVER |
| Chave do AGENT vazada | renovação exige chave nova na folha mais recente; folha antiga `superseded`; auditoria de clonagem; revogação por fingerprint + `session_epoch` |
| Comprometimento do SERVER | = comprometimento da autoridade de AGENT (assumido); raiz offline e intermediária restrita limitam a persistência |
| Reuso/bifurcação entre organizações | vínculo explícito por organização; operações de identidade compartilhada só por administrador global |
| Confusão/downgrade entre CAs | um modo por instalação; `pki_mode` no grant; mistura falha fechada |
| Relógio errado | validade conferida pelo SERVER; sessão encerrada após `not_after`; AGENT usa tempo confiável (DEC-036) |
| DoS no enrollment | listener separado, limite de taxa, corpo mínimo, validação de formato antes do banco |

## 7. Ferramenta `tarantula-server pki`

`init-root` e `sign-intermediate` (máquina da raiz, offline), `init-intermediate` (gera a chave da intermediária e o CSR), `import-intermediate` (valida pathlen, EKU, CA e a correspondência com a chave pendente), `status` (validades, serial, fingerprints, alerta de rotação, `--export-revoked`), `revoke <fingerprint>` (auditado com ator “console”). **Sem `sign`**: emissão fora do fluxo de grant não existe; os testes chamam a biblioteca. Nenhum comando imprime chave privada.

## 8. Entregas da 02-T9 e fora de escopo

Migração `agent_certificates` + função de consumo do modo `managed`; contrato de `POST /agent/v1/enroll` na fonte única (DEC-064: formato do CSR, campo do ID, resposta, erros); configuração (`pki_mode`, caminhos, `TARANTULA_PKI_KEY`) com falha fechada. Testes além dos da tarefa: handshake tonic real com folha gerenciada, `openssl -x509_strict`, folha limitada pela intermediária, CSR com DER não mínimo/bytes sobrando/P-384/RSA/Ed25519, grant de outro modo recusado, sessão encerrada após `not_after`, limite de taxa ignorando `X-Forwarded-For`. Adiado para a 02-T12 (junto de `binding_mode`, `superseded` e do grant de reenrollment): o teste de reenrollment de identidade compartilhada por administrador de organização recusado. Fora de escopo: HSM/TPM, OCSP/CRL, atestação de hardware, rotação automática da raiz, interface WEB de PKI (02-T17), prova em plataforma da matriz (E4, OND-07). Valores de validade são os aprovados em P-20/P-21 ou provisórios configuráveis, marcados como tais na configuração.
