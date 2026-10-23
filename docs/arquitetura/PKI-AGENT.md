# PKI do AGENT — desenho v1 (02-T7)

**Estado:** desenho do Gerente, 23/10/2026, sujeito à revisão do Sênior. Fundamenta DEC-089/090/091 (grants e consumo), DEC-123/125 (identidade e segredo mestre do AGENT), DEC-126 (X.509 sem crate nova) e P-20/P-21 (DEC-114). Não autoriza ação em ambiente real.

## 1. Modos

| Modo | Quem emite | Uso |
|---|---|---|
| **Externo** (DEC-091, mantido) | CA do operador, configurada em `TARANTULA_AGENT_CLIENT_CA`; o AGENT apresenta o token no primeiro `AgentHello`. | Instalação com PKI corporativa. |
| **Gerenciado** (novo, P-20) | O próprio SERVER, por uma CA intermediária restrita a certificados de cliente de AGENT. | Instalação sem CA corporativa. |

Os dois modos coexistem por instalação; a configuração escolhe um. No modo gerenciado a cadeia de confiança do handshake mTLS é a da intermediária do SERVER.

## 2. Hierarquia e custódia (modo gerenciado)

- **Raiz offline:** gerada por `tarantula-server pki init-root` numa máquina fora do serviço; a chave da raiz nunca entra no processo do SERVER, nem em backup do SERVER. Só assina a intermediária (cerimônia manual, ECDSA P-256, validade da raiz 10 anos).
- **Intermediária restrita:** `pathlen:0`, `nameConstraints` não aplicável; `keyUsage = keyCertSign`; assina somente folhas de cliente. Validade 3 anos. A chave fica cifrada em repouso no armazenamento do SERVER sob uma chave derivada do segredo mestre do SERVER (mesma custódia dos demais segredos da instalação); `pki status` mostra a validade restante. Rotação por nova intermediária assinada pela raiz, com as duas confiáveis em transição.
- **Folha do AGENT:** ECDSA P-256 (chave gerada no AGENT, DEC-123), validade **180 dias** (P-21), renovável enquanto restarem ≥ 1 e ≤ 60 dias (a renovação ocorre pela sessão aberta, mesmo mTLS). Campos definidos **somente pelo SERVER**, nunca copiados do CSR: serial aleatório de 128 bits; assunto `CN=agent:<uuid>`; SAN `URI:urn:tarantula:agent:<uuid>`; `keyUsage = digitalSignature`; `extendedKeyUsage = clientAuth`; `basicConstraints CA:FALSE` crítico; sem extensões pedidas pelo solicitante.

## 3. Montagem do certificado (DEC-126)

DER montado no SERVER com `ring` para assinar e a mesma disciplina do CSR do AGENT (`csr.rs`): comprimentos codificados por função única com teto, `INTEGER` positivo mínimo, OIDs fixos (ecdsa-with-SHA256, id-ecPublicKey, prime256v1, extensões), `Validity` em `UTCTime` até 2049, assinatura ASN.1 sobre os bytes exatos do `TBSCertificate`. Todo certificado emitido é **relido e verificado** antes de sair (`x509-parser` + verificação da assinatura com a chave pública da intermediária + cadeia contra a raiz); falha na releitura aborta a emissão. Os testes validam também com `openssl verify`/`openssl x509 -text` no laboratório.

## 4. Enrollment — `POST /agent/v1/enroll`

- Listener HTTPS **sem mTLS** (servidor autenticado por certificado do SERVER), separado do listener gRPC mTLS; limite de taxa por IP e global, corpo ≤ 16 KiB, sem enumeração (respostas de erro uniformes para grant inválido/expirado/revogado/usado).
- Entrada: token do grant (256 bits, DEC-089) no cabeçalho `Authorization: Bearer`, e CSR PKCS#10 DER (ECDSA P-256 + SHA-256) com prova de posse (assinatura verificada). Algoritmo ou curva fora da lista permitida → 400 (`unsupported`). Assunto, SAN e extensões do CSR são **ignorados**.
- Efeito atômico numa transação: consome o grant (função SQL única, como DEC-091), cria/atualiza `agent_identities` (`certificate_sha256` do certificado emitido, `mode`), grava o vínculo à organização e persiste o certificado emitido em `agent_certificates` (serial, fingerprint, `not_before/after`, `status`). A resposta devolve a cadeia (folha + intermediária) em PEM.
- **Resposta perdida:** repetir o mesmo token com o **mesmo CSR** (mesma chave pública) devolve o mesmo certificado, sem emitir novo (idempotência pela chave pública do CSR); outro CSR com o mesmo token é recusado.
- Corrida entre dois enrollments com o mesmo grant: um vence; o outro recebe a resposta uniforme de erro.

## 5. Ciclo de vida

- **Renovação online (02-T12):** o AGENT envia `RenewalRequest` (novo CSR) na sessão mTLS aberta; o SERVER emite nova folha com o mesmo `agent_instance_id`, grava em `agent_certificates` e atualiza a lista de fingerprints válidos; a antiga permanece válida até expirar ou ser revogada. Identidade revogada nunca renova; renovação não estende além da política.
- **Revogação:** por vínculo (DEC-088) e por identidade (`POST .../agents/{id}/revoke`): `status='revoked'` e `session_epoch` incrementado; a sessão aberta cai no próximo frame. **Sem CRL**: o SERVER mantém, por identidade, a lista de fingerprints aceitos; só fingerprint conhecido e ativo autentica.
- **Vencido/perdido:** reenrollment por novo grant (`re-enrollment-grants`) preserva `agent_instance_id` e spool; o novo par de chaves substitui o antigo.
- **Modo exclusivo/compartilhado (P-24):** padrão exclusivo (um vínculo de organização por identidade); compartilhado só se o grant declarar. Segundo vínculo em AGENT exclusivo é recusado.
- **Sessão concorrente (DEC-124):** nova sessão da mesma identidade substitui a anterior com auditoria.

## 6. Modelo de ameaça (resumo)

| Ameaça | Controle |
|---|---|
| Token de grant roubado/replay | uso único atômico, validade curta, só hash no banco, resposta uniforme, limite de taxa |
| CSR malicioso (campos, extensões, algoritmo fraco) | só a chave pública é usada; algoritmo/curva em lista fechada; assunto/SAN/EKU do SERVER |
| Comprometimento do SERVER | raiz offline; intermediária restrita (pathlen 0, só clientAuth de AGENT) limita o dano; rotação da intermediária |
| Chave privada do AGENT exfiltrada | nunca sai do host; cifrada sob DPAPI/`systemd-creds` (DEC-079/125); revogação por fingerprint + `session_epoch` |
| Reuso de certificado em outra organização | vínculo explícito por organização; assunto sem organização; autorização final no SERVER |
| Relógio do host errado | validade de certificado conferida pelo SERVER com seu relógio; AGENT usa tempo confiável (DEC-036) para operações dependentes de tempo |
| DoS no endpoint de enrollment | listener separado, limite de taxa, corpo mínimo, nada de trabalho caro antes de validar o formato do token |

## 7. Ferramenta `tarantula-server pki`

`init-root` (cerimônia, fora do serviço, imprime o certificado da raiz e grava a chave cifrada por senha fornecida por stdin), `import-intermediate` / `init-intermediate` (gera a chave da intermediária e o CSR; a raiz assina offline com `sign-intermediate`), `status` (validades, serial, fingerprints), `sign` (diagnóstico: emite folha de teste só em laboratório), `revoke <fingerprint>` (equivale ao endpoint administrativo). Nenhum comando imprime chave privada.

## 8. Fora de escopo / pendente

HSM/TPM da raiz; OCSP/CRL; atestação de hardware do AGENT; rotação automática da raiz; interface WEB de PKI (a inscrição na WEB é 02-T17); prova em plataforma da matriz (E4, OND-07). Valores numéricos de validade (180 d, 60 d, 3 a, 10 a) são os aprovados em P-21/P-20 ou provisórios configuráveis e marcados como tal na configuração.
