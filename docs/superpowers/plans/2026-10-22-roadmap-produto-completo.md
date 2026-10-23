# Tarântula — Roadmap executável do produto completo

**Estado:** plano do Gerente, 22/10/2026 (destino sugerido: `docs/superpowers/plans/2026-10-22-roadmap-produto-completo.md`). Governa-se por DEC-113 (meta de produto completo, ordem “Pipeline primeiro”, simuladores de laboratório, gates G2/G3 conservadores). Não reabre decisões anteriores e não altera `docs/DECISOES.md`: tudo que está marcado “DEC técnica a registrar” é proposta do Gerente a registrar quando a tarefa correspondente começar. Nada aqui autoriza rede real, ativos reais, publicação, nem dependência nova sem o procedimento da seção 2.

**Base de fatos (lida no repositório em 22/10/2026):** o repositório não tem nenhum commit. O SERVER tem migrações 0001–0034 (o STATUS cita até 0033), 35 operações em `protocol/admin.openapi.yaml`, gRPC mTLS de AGENT (`agent_session.proto`), ingestão durável de eventos ≤ 64 KiB, grants de enrollment e agendas de status TCP. O AGENT é só biblioteca (`lib.rs`: spool, sessão, scheduler, NTS, provedores de chave) sem `main.rs`. Não há no código: NATS/outbox, SSH, Telnet, SNMP, REST de equipamentos, diff, Git, S3, políticas, alertas, CLI/TUI, terminal, descoberta, pacotes. O WEB tem Visão geral, Dispositivos, Usuários, Configurações (Geral, Segurança, Organizações, Agentes=grants), Agendamentos de status e Login; os demais itens do menu estão desabilitados com “Em breve”.

---

## Resumo executivo

| Item | Valor |
|---|---|
| Ondas | 01R (residual da OND-01), 02 (continuação), 03, 04, 05, 06, 07 |
| Tarefas planejadas | 14 + 21 + 23 + 16 + 12 + 10 + 14 = 110 |
| Esforço (ordem de grandeza, dias de Pleno, sem revisão) | 01R ≈ 45; 02 ≈ 80; 03 ≈ 170; 04 ≈ 105; 05 ≈ 70; 06 ≈ 60; 07 ≈ 90. Total ≈ 620 dias de Pleno |
| Calendário com 3 Plenos, 2 Júniores, 1 Sênior | ≈ 40 a 46 semanas, incluindo o ensaio real de 30 dias; é estimativa, a reestimar ao fim de cada onda. Revisão do Sênior é gargalo serial |
| Caminho crítico | decisões de PKI e dependências (02) → transportes e modelos (03) → ensaio real de 30 dias (calendário fixo, iniciar cedo) |
| Maior risco imediato | repositório sem commits e sem CI: paralelismo e rollback inseguros (P-00) |
| Lacunas de escopo descobertas | hospedagem/distribuição da WEB não está na matriz DEC-040; SSO, NetBox, Vault, Bugtracker e “janelas de mudança” aparecem no mockup sem decisão; operador sem grants de permissão (DEC-074) |

---

## 0. Convenções

### 0.1 Papéis e tamanhos
- **Gerente** (Fable): contratos, DEC técnicas, integração serial de arquivos compartilhados, STATUS. **Sênior** (Opus): revisão obrigatória em migração/RLS/auth/mTLS/PKI/credenciais/parsers/protocolo/isolamento, sempre com arquivo:linha e separação evidência × hipótese. **Pleno** (Sonnet): código. **Júnior** (Haiku): testes, simuladores, docs, verificações; o Pleno revisa o que o Júnior escreve.
- Tamanho em dias de Pleno: **S** ≤ 1,5; **M** 2–4; **L** 5–8; **XL** 9–15. Tarefa XL deve ser dividida em subtarefas de ≤ 8 dias antes de despachar.
- IDs: `01R-Tn`, `02-Tn` (continua T1–T6 do plano antigo, já parciais), `03-Tn` … `07-Tn`. Decisões de produto: `P-nn`.

### 0.2 Níveis de evidência (usar nas afirmações do STATUS, nada acima do que foi provado)
| Nível | Significado |
|---|---|
| E0 | planejado/documentado |
| E1 | implementado e compila (clippy/fmt/typecheck/build) |
| E2 | provado por teste automatizado, inclusive banco com `TARANTULA_TEST_REQUIRE_DB=1`, dono NOSUPERUSER, mutações provadas por proteção |
| E3 | provado contra simulador de laboratório (persona identificada, digest da imagem, hash da fixture) |
| E4 | homologado numa combinação real da matriz DEC-040 (VM/host dedicado) |
| E5 | validado em equipamento físico real (fora do escopo autorizado; nunca declarado) |

“Compatível” em UI, doc ou matriz só pode ser E3 rotulado “validado em simulador” até existir E5. Simulador não certifica suporte físico (DEC-113).

### 0.3 Regras de engenharia transversais (DEC técnicas T-01…T-08 a registrar na semana 1)
- **T-01 Migrações imutáveis.** A partir da conclusão de 01R-T1, as migrações 0001–0034 viram baseline congelado (checksum em teste). Sem edição in place (as 0029–0032 foram editadas no desenvolvimento). Mudança só por migração nova, em expansão/transição/remoção. Faixas reservadas por onda: 01R 0035–0049; 02 0050–0069; 03 0070–0109; 04 0110–0149; 05 0150–0179; 06 0180–0189; 07 0190+. Lacunas são aceitas; o Integrador confere a ordem no merge. Bancos de teste são descartáveis.
- **T-02 Um módulo Rust por domínio.** Cada domínio novo nasce em `Tarantula-SERVER/src/<dominio>.rs` expondo `pub fn routes() -> Router<AppState>`; `src/auth.rs` (1.894 linhas) e `src/assets.rs` (1.469) não crescem além do estritamente necessário. Arquivos compartilhados têm um único escritor, o **Integrador** (Gerente ou Pleno-1 designado): `src/http.rs`, `src/lib.rs`, `src/main.rs`, `protocol/admin.openapi.yaml`, `protocol/agent_session.proto`, `crates/contracts/**`, Cargo.toml (raiz e crates), `Tarantula-WEB/routes/web.php`, `app/Services/ServerApi.php`, `resources/js/Components/AppLayout.vue`, `SettingsLayout.vue`, `docs/STATUS-IMPLEMENTACAO.md`, `docs/DECISOES.md`. Trilhas entregam fragmentos (patch de rota, trecho OpenAPI) e o Integrador aplica em janela diária.
- **T-03 Testes de banco** seguem QUALIDADE.md: um banco novo por suíte, `tarantula_*test*`, dono NOSUPERUSER NOBYPASSRLS, papel runtime sem LOGIN próprio, `TARANTULA_TEST_REQUIRE_DB=1`. Toda mutação de proteção nova tem “mutação provada” (quebra a proteção, vê o teste falhar, restaura).
- **T-04 Negativos de segurança padronizados.** Todo endpoint com `{organizationId}` entra numa matriz gerada `tests/authorization_matrix.rs`: 4 papéis × (própria organização, organização B, organização suspensa, vínculo revogado, sem sessão, sessão revogada). Falha de qualquer célula bloqueia a onda.
- **T-05 Python** só em ferramentas, simuladores e testes (DEC-012). Coletor e conectores são Rust. Local: `Tarantula-SERVER/tools/` (lab-sim, lint de contrato, paridade CLI).
- **T-06 Regra “nenhum dado fictício”**: seção 5.2. Seeds só existem em `.local/`/laboratório; nenhum literal do mockup no código de produto.
- **T-07 Tamanho de evento**: payload de evento ≤ 64 KiB (DEC-082); o que exceder usa o canal de artefatos (03-T11).
- **T-08 Estados de job** distinguem aceito, despachado, em execução, concluído, falho, incerto, cancelado (DEC-071); “incerto” nunca é repetido às cegas.

### 0.4 Correções de fatos nos documentos (01R-T1)
STATUS cita migrações até 0033 (existe 0034); DEC-098 consta como pendente no STATUS, mas há migrações 0033/0034, rotas `/password-check`, `PasswordCheckController.php` e `tests/password_check.rs`/`PasswordCheckTest.php` (confirmar fechamento com o Sênior e atualizar o STATUS); a sequência de ondas de `REQUISITOS.md` (OND-04 autonomia, 05A/B/C) é superada por DEC-113. `docs/superpowers/plans/2026-10-13-plano-mestre.md` mantém os gates G0–G5 e a ordem antiga: marcar como histórico.

---

## 1. Inventário de lacunas contra o “produto completo”

### 1.1 Por área
| # | Área | Estado | Evidência | O que falta | Onda |
|---|---|---|---|---|---|
| 1 | Identidade, contas, MFA | Parcial | `src/auth.rs`, `bootstrap.rs`, `console.rs`, `recovery*.rs`, migrações 0001–0034, OpenAPI `/auth/*`, `/users`; DEC-046–077, 095, 097–098, 107–112 | editar perfil (nome, e-mail) e `GET /users/{id}`; último acesso; sessões individuais listáveis/revogáveis (DEC-061 só tem logout); prova de tempo confiável para TOTP/sessão (G3); interoperabilidade com dois autenticadores reais (DEC-058); aprovar Argon2id final (código usa 64 MiB/2/1, DEC-052 pede aprovação); rate limits finais e CSP completa (G2); prova no navegador de troca de senha/TOTP, cookie `Secure`, expiração de 8 h; PTY real do console de recuperação; prova do desbloqueio de 15 min do bootstrap com relógio injetado | 01R |
| 2 | Organizações, vínculos, papéis | Parcial | OpenAPI `/organizations`, `/memberships`; `Pages/Organizations/*` | renomear/`GET` por id, unicidade de nome, catálogo de papéis servido pelo SERVER (`GET /roles`, fonte única para WEB/CLI), linha “Integrações e agentes” da matriz (TBD em CONTRATO-OND-01 §6) | 01R |
| 3 | Permissões operacionais do operador (DEC-074/075) | Ausente | só permissões implícitas por papel em `assets.rs`/`agents.rs` | entidade de grant (capacidade, escopo, validade obrigatória), função central de autorização, exclusão de ativo como permissão separada | 01R |
| 4 | Auditoria | Parcial (só escrita) | tabela `audit_events` (0001), DEC-105 | API de leitura com cursor/filtros/redação, UI (“Atividade recente”), retenção, prova de append-only para o runtime, outbox | 01R, 03 |
| 5 | Inventário | Parcial | `assets.rs`, `CONTRATO-INVENTARIO.md`, `Pages/Assets/Index.vue` | detalhe `GET`, exclusão lógica/restauração (DEC-075), sites como entidade (hoje texto livre), filtros por tag/site/fabricante/ordenação, importação/exportação CSV, vínculo ativo↔AGENT, vínculo ativo↔credencial, vínculo ao catálogo de modelos | 01R, 02, 03 |
| 6 | Catálogo de modelos e compatibilidade | Ausente | nenhum schema/motor/registro; DEC-016/017 | schema JSON v1 estrito, crate de validação, registro versionado imutável, matriz de evidência por fabricante/modelo/firmware/protocolo, primeiro catálogo (DEC-113) | 03 |
| 7 | Credenciais e cofres (DEC-021/026) | Ausente | `src/credentials.rs` é Argon2/TOTP, não cofre de equipamentos | perfis (SSH senha/chave, Telnet, SNMP v2c/v3, HTTPS token/basic), cofre local cifrado abastecido pelo SERVER, cofre externo, combinação por organização, validade/expiração, rotação, chaves de host | 03 |
| 8 | Enrollment, PKI, identidade do AGENT | Parcial | migrações 0017, 0023, 0024; `agents.rs`, `agent_enrollment.rs`; DEC-089–091 | emissão de certificado a partir de CSR gerado no AGENT, instalação protegida da chave, renovação online, revogação por certificado, reenrollment, lista/gestão de AGENTs, modo exclusivo/compartilhado imposto, política de sessões concorrentes, rotação de trust roots | 02 |
| 9 | AGENT como serviço e autonomia offline | Parcial | `runtime.rs`, `session.rs`, `spool.rs`, `status_scheduler.rs`, `trusted_time.rs`, `nts_time.rs`, `key_provider.rs`; `ond02-verificacao.md` | binário e serviço (Windows SCM, systemd), configuração tipada, supervisor multi-organização, pacote de operação assinado com validade, âncora de tempo persistente/bootstrap NTS/Windows, limiares de disco com ENOSPC físico, retenção local pós-recibo, 30 dias não provado | 02, 07 |
| 10 | Transportes e coleta | Ausente (só TCP) | `status_probe.rs` | SSH CLI, Telnet legado, REST/HTTPS, SNMP v2c/v3, motor de modelos, sanitização, normalização, fatos (interfaces, vizinhos) | 03 |
| 11 | Versionamento, diff | Ausente | — | coleções/versões/projeção, três representações com hashes, dedupe por ativo, API de versões e diff, patch | 03 |
| 12 | Retenção central (DEC-027) | Ausente | `Settings` “Retenção” é “Em breve” | política por organização, proteção, estimativa, purga em fases, tombstones | 03 |
| 13 | Exportação Git e S3 | Ausente | `artifacts.rs` só guarda envelopes pequenos em disco local | fila Git, destino por organização, divergência, backend S3 opcional, leitura de artefatos grandes | 03 |
| 14 | Políticas e conformidade | Ausente | — | domínio, avaliação, simulação, exceções, agregações, resultados canônicos | 04 |
| 15 | Correções, restauração, escrita offline | Ausente | — | máquina de estados, ação tipada, snapshot, travas, correção automática, tetos e autorizações assinadas | 04 |
| 16 | Agendas e jobs | Parcial | `0021_agent_status_schedules.sql`, `StatusSchedules/Index.vue` | tipos config/fatos/política, cron/calendário com fuso, alvo por tag/site/modelo, jobs, executar agora, pausar/cancelar, progresso | 03, 04 |
| 17 | Alertas e notificações | Ausente | — | catálogo de alertas, ciclo (reconhecer/silenciar/resolver), canais, entregas com retry, sino, logs do AGENT | 04 |
| 18 | Descoberta e topologia | Ausente | — | escopos CIDR, execuções, candidatos, registro idempotente, grafo observado/inferido/manual | 05 |
| 19 | Terminal remoto | Ausente | — | tickets, relé WebSocket↔AGENT, PTY SSH/Telnet, limites, gravação opcional, auditoria | 05 |
| 20 | Ferramentas | Ausente | — | scanner, verificador de portas (via AGENT), editor de sub-redes (cliente) | 05 |
| 21 | CLI/TUI | Ausente | só `tarantula-server migrate|bootstrap|recover-*|serve` | cliente tipado, CLI completa, TUI completa, contas de serviço/tokens, doctor | 06 |
| 22 | Configurações | Parcial | Geral, Segurança (senha, TOTP, consulta de senhas), Organizações, Agentes (grants) | Retenção, Notificações, Integrações; interruptor Telnet por organização; informação de 2FA obrigatório; SSO e NetBox do mockup (P-03, P-04) | 03, 04 |
| 23 | Mensageria (NATS JetStream), outbox/inbox | Ausente | nenhuma referência em `src/` (só prova OND-00 T5) | outbox transacional, publicador, consumidores, inbox, readiness por capacidade | 03 |
| 24 | Instalação e pacotes | Protótipo | `homologacao/06-conclusao.md` (T8, binário sintético) | `.deb`, `.msi`, OCI reais, serviços, ACLs, assinatura, entrega da WEB (P-08) | 07 |
| 25 | Plataformas da matriz | Não provado | provas em Windows 11 26H2 + Podman/WSL | todas as combinações de DEC-040 | 07 |
| 26 | Observabilidade, backup, restauração, upgrade | Ausente | só `/healthz/live` e `/healthz/ready` | métricas, logs correlacionados, backup/restore coordenado, manutenção, upgrade | 06, 07 |
| 27 | Escala (DEC-015) | Não medido | só um EXPLAIN do portão de senha | perfis de carga 1k/5k/10k/20k, p50/p95/p99, limites | 07 |
| 28 | Tempo confiável | Parcial | `trusted_time.rs`, `nts_time.rs` (rkik-nts 1.4.0) | âncora persistente protegida, bootstrap, NTS no Windows, relógio do SERVER para TOTP/sessão | 02, 01R |
| 29 | Processo | Fraco | “branch master sem commits”; sem CI | baseline versionado, CI local reproduzível (scripts), STATUS corrigido | 01R |

### 1.2 Telas do mockup × estado atual × onde ficam reais
| Tela / elemento do mockup | Estado atual na WEB | Falta e onda |
|---|---|---|
| Login | real (usuário + senha + TOTP) | botão “Continuar com SSO” e rótulo “e-mail” sem decisão: remover ou implementar (P-03) — 01R |
| Visão geral | real: total, estados observados, fabricantes; demais cartões “Em breve” | Em conformidade, Alertas críticos (04); Jobs 24 h, Backups 24 h, Mudanças de config, Fila de sincronização (03); Conformidade por site, Alertas abertos, Divergências (04); Atividade recente (01R); seletor 24 h/7 d/30 d e filtro de site, “Sincronizar tudo”, “Atualizado há N s” (03) |
| Dispositivos | lista/criar/editar/busca/filtros por estado | detalhe; colunas “Último backup”, “Versões”, conformidade; “Exportar”, “Importar via CSV” (01R); wizard “Novo dispositivo” com “Testar conexão” e política (03/04) |
| Detalhe do dispositivo | inexistente | cabeçalho e fatos, abas Configuração/Histórico/Diff anterior/Diff comparativo/Informações/Interfaces (03); Conformidade, “Corrigir agora/tudo”, “Reverter” (04); Vizinhos, Terminal (05) |
| Topologia | “Em breve” | 05 |
| Padrões / conformidade | “Em breve” | 04 (lista, detalhe, regras, simulação, assistente de 3 etapas, versões, restaurar) |
| Credenciais | “Em breve” | 03 |
| Agendamentos / jobs | só agendas TCP de status | 03 (coleta) e 04 (tela completa) |
| Ferramentas | “Em breve” | 05 (scanner e verificador reais; sub-redes no cliente) |
| Changelog | inexistente | 01R-T10 (notas embutidas; sem verificação de atualização externa, P-06) |
| Alertas e logs | “Em breve” | 04 |
| Usuários e permissões | real, quatro papéis; sem edição, sem sessões, sem grants | 01R |
| Configurações | Geral/Segurança/Organizações/Agentes reais | Retenção (03), Integrações (03), Notificações (04), Telnet/SSO (P-03) |
| Sino de notificações, busca, “Reportar bug”, rodapé “Coletor” | desabilitados/estáticos | 04 (sino e relatório de problema), 01R/03 (busca, P-07), 02 (estado de AGENTs no rodapé) |

### 1.3 O que ainda falta para considerar a OND-01 realmente completa
Fechar R-01…R-19 (cada item mapeia para uma tarefa 01R):
- **R-01** perfil de conta editável e último acesso (T2). **R-02** sessões listáveis e revogáveis individualmente (T3). **R-03** renomear organização, unicidade (T4). **R-04** catálogo de papéis servido pelo SERVER (T4). **R-05** grants de operador com escopo e validade (T5). **R-06** sites (T6). **R-07** detalhe, exclusão lógica e restauração de ativo, filtros/ordenação (T7). **R-08** importação/exportação CSV (T8). **R-09** leitura da auditoria + UI (T9). **R-10** Changelog (T10). **R-11** WEB das lacunas acima (T11). **R-12** teste de contrato rota↔OpenAPI e cliente independente sem WEB (T12). **R-13** E2E no navegador das jornadas não verificadas, PTY real do console, TOTP em dois autenticadores reais, desbloqueio do bootstrap com relógio injetado, aprovação do Argon2id final, valores de rate limit e CSP (T13). **R-14** “convites” ficam inexistentes por decisão (DEC-093: fluxo é “Nova conta”); registrar na documentação. **R-15** recuperação sem outro administrador já existe (DEC-097); manter. **R-16** DEC-098: confirmar fechamento e atualizar STATUS (T1/T14). **R-17** migrações congeladas e STATUS corrigido (T1). **R-18** matriz de autorização automatizada (T-04, em T5). **R-19** revisão final do Sênior e fechamento do G2 local da OND-01 por DEC técnica (T14).
- Não pertencem à OND-01: contas de serviço/tokens (06-T2), toggle Telnet (03), políticas/agendas do administrador da organização (04, P-40).

### 1.4 Itens do mockup/SDDs sem decisão (não implementar sem resposta)
Do mockup: SSO SAML/OIDC; integração NetBox; HashiCorp Vault como único cofre; Slack/E-mail/Webhook como canais; “Reportar bug” para o Bugtracker da MagicMidia; “janelas de mudança” (“3 fora da janela”); verificação de atualização (“próxima verificação em 6 h”); busca global; “Exportar CSV” do scanner. Dos SDDs (propostas): SBOM, inteligência de vulnerabilidades, security score, correlação, blast radius, JIT secrets, ABAC, packs de política assinados, Model Studio, YAML como autoria. Ficam fora da v1 até decisão; se o responsável os quiser, entram como ondas posteriores nomeadas.

---

## 2. Regras de decisão neste roadmap

- **Decisão técnica (Gerente decide, registra DEC-114+):** formato, nomes, limites, algoritmos, módulos, organização de testes, escolha entre alternativas já descritas em ARQUITETURA, valores operacionais conservadores marcados “provisório” e configuráveis.
- **Decisão de produto (voltam ao responsável):** vale o critério DEC-010/113: o que muda comportamento visível, retenção/validade com efeito jurídico ou de segurança, escopo funcional não aprovado, custo/licença, e **dependências novas** (DEC-106). Para dependências, recomenda-se uma **autorização única de política (P-01)**; cada onda traz um relatório de dependências (nome, versão exata, licença, mantenedor, tamanho, `cargo audit`/`cargo deny`) que o Gerente aprova dentro da política.
- **Gates G1–G4 (OND-02) e G2–G4 (OND-01):** fecham por DEC técnica conservadora + evidência E2/E3. O que não alcançar E4 permanece rotulado “não homologado” no STATUS, na matriz e na UI; nenhum gate é declarado fechado por evidência de laboratório auxiliar.

### 2.1 Lote de DEC técnicas a registrar na semana 1 (títulos)
DEC-114 imutabilidade de migrações, faixas e integrador (T-01/T-02) · DEC-115 login imutável, e-mail opcional/normalizado/não único, perfil editável · DEC-116 sessão com ID público e metadados informativos; revogação individual · DEC-117 grants de operador (capacidades, escopo, validade obrigatória, teto) — valores dependem de P-10 · DEC-118 exclusão lógica de ativo (depende de P-11) · DEC-119 sites como entidade com migração do texto livre · DEC-120 leitura de auditoria (redação por lista fechada de chaves) · DEC-121 catálogo de papéis servido pelo SERVER · DEC-122 AGENT: binário único, configuração TOML tipada, serviço Windows/systemd · DEC-123 sessões concorrentes da mesma identidade: substituir a anterior com auditoria · DEC-124 (condicional a P-20) desenho PKI.

---

## 3. Ondas

### 3.0 Grafo e calendário macro
```
01R ──► 02 ──► 03 ──► 04 ──► 06 ──► 07
        │       └────► 05 ─────┘     (05 começa após 03-T12; pode sobrepor 04)
        └─ soak de status (30 d) inicia ao fim da 02
                  └─ soak de coleta (30 d) inicia quando 03 estabiliza
```
Semanas aproximadas (3 Plenos, 2 Júniores, 1 Sênior): 01R 1–4; 02 2–8; 03 7–20; 04 17–27; 05 22–31; 06 28–35; 07 30–44 (inclui o segundo ensaio de 30 dias sobre o release candidate). A OpenAPI cresce em cada onda e o `tools/check_parity.py` (06-T7) já roda em modo informativo desde a 03, para que a OND-06 não encontre dívida de paridade.

---

### 3.1 OND-01 residual (01R)

**Objetivo.** Cadastro, identidade e autorização completos, auditáveis e prontos para servir de base às ondas seguintes; remover a dívida de provas listada em 1.3.

**Escopo funcional.**
- Usuário: `GET /users/{id}` (administrador global), `PATCH /users/{id}` ampliado (nome de exibição, e-mail; status mantido), `PATCH /auth/me` (nome, e-mail próprio), `GET /users/{id}/memberships`, `last_login_at`. Login é imutável (DEC técnica). Sem convites e sem redefinição de senha de terceiros pela WEB (console, DEC-062).
- Sessões: `GET /auth/sessions`, `DELETE /auth/sessions/{sessionId}`, “encerrar as demais”, `GET/DELETE /users/{id}/sessions[...]` (administrador global). Metadados informativos (criação, última atividade, “origem informada pela WEB”).
- Organização: `GET /organizations/{id}`, rename via `PATCH` (If-Match), nome único sem distinção de caixa (migração aborta listando duplicatas, padrão da 0025). `GET /roles` (catálogo fixo de papéis e permissões, fonte única).
- Grants de operador: tabela `operator_grants` (organização, usuário, capacidade ∈ {`asset.delete`, `collection.run`, `discovery.run`, `terminal.open`, `change.apply`}, escopo ∈ {organização, site, tag, ativo}, `valid_from`, `valid_until` obrigatório, teto por organização, revisão, motivo, concedente). Endpoints `/organizations/{o}/operator-grants` (CRUD, administrador da organização/global), `GET /auth/me/grants`. Função central `authorization::require(ctx, Capability, Target)` substitui verificações ad hoc.
- Sites: `sites` (organização, nome único, descrição, CIDRs opcionais) e `assets.site_id`; migração cria sites a partir dos textos livres distintos por organização.
- Ativo: `GET`, `DELETE` (lógico, exige estado `decommissioned` e a capacidade `asset.delete`), `POST .../restore`, filtros `tag`, `site_id`, `vendor`, `sort`; `POST /assets/import` (dry-run e commit atômico, linhas com erro retornadas) e `GET /assets/export` (CSV com neutralização de fórmulas).
- Auditoria: `GET /organizations/{o}/audit-events` e `GET /audit-events` (global), cursor keyset, filtros (ator, ação por prefixo, resultado, intervalo), redação de `details` por lista fechada.
- `GET /api/v1/changelog` com notas embutidas no build.

**Contratos a congelar.** OpenAPI dos itens acima (única fonte); migrações da faixa 0035–0049; catálogo de capacidades e papéis; formato do CSV (colunas, limites, codificação UTF-8, máximo de linhas por requisição); campos permitidos na auditoria.

**Decisões técnicas (recomendação).** Login imutável; e-mail minúsculo, ≤ 254, não único; ID público de sessão = UUID gerado, separado de `token_hash`; grant com validade obrigatória e teto da organização ≤ teto da instalação; exclusão lógica com `deleted_at`, hostname liberado após a exclusão; CSV com no máximo 5.000 linhas por requisição e commit tudo-ou-nada; auditoria de leitura segue DEC-105.

**Decisões de produto.**
| ID | Pergunta | Recomendação |
|---|---|---|
| P-10 | Validade máxima e padrão das permissões do operador? | teto de instalação 90 dias; padrão 30 dias para coleta e descoberta, 8 horas para terminal, 24 horas para aplicar mudança; organização pode reduzir |
| P-11 | Exclusão de ativo: lógica (restaurável) ou física imediata? | lógica; purga física após 90 dias configuráveis; histórico de versões segue a retenção de DEC-027 |
| P-12 | Retenção da auditoria? | 365 dias padrão, “manter tudo” opcional (instalação) |
| P-13 | Administrador redefine acesso de outro usuário pela WEB? | não; manter console (DEC-062) |

**Dependências e gates.** Nenhuma onda anterior; T5 (grants) bloqueia 03-T13 e 05-T7. Gates: G2 local da OND-01 (por DEC técnica após 01R-T14).

**Tarefas.**
| ID | Tarefa | Dono | Arquivos principais | Pronto quando | Testes obrigatórios |
|---|---|---|---|---|---|
| 01R-T1 | Baseline e guardas de processo; corrigir STATUS (0034, DEC-098, inventário de “Em breve”) | Gerente, Júnior | `Tarantula-SERVER/migrations/CHECKSUMS.sha256`, `tests/migration_checksums.rs`, `docs/STATUS-IMPLEMENTACAO.md` | alterar qualquer migração 0001–0034 faz o teste falhar; STATUS descreve o código real (S) | mutação: editar uma migração e ver falha; sem DB |
| 01R-T2 | Perfil de conta e último acesso | Pleno | `src/users.rs`, migração `users_profile`, OpenAPI, `tests/users_profile.rs` | R-01 completo (M) | IDOR (administrador da organização não lê usuário de outra organização; operador/leitor não leem), If-Match 412, idempotência, e-mail inválido 422 por campo, auditoria sem valores de PII, login imutável |
| 01R-T3 | Sessões individuais | Pleno, Sênior | `src/sessions.rs`, migração `sessions_public_id`, `tests/sessions_api.rs` | revogar uma sessão preserva a outra; sessão revogada não autentica (M) | IDOR por ID de sessão (404), usuário comum não vê sessões alheias, administrador global revoga e é auditado, suspensão revoga todas, idempotência do DELETE |
| 01R-T4 | Rename de organização, unicidade, `GET /roles` | Pleno | `src/roles.rs`, `src/auth.rs` (mínimo), migração `organization_name_unique`, `tests/organization_rename.rs` | R-03/R-04 (S) | duplicata aborta migração listando nomes; If-Match; administrador da organização não renomeia (403); roles somente leitura |
| 01R-T5 | Grants de operador + função central de autorização + matriz T-04 | Pleno, Sênior (obrigatório) | `src/operator_grants.rs`, `src/authorization.rs`, migração `operator_grants`, `tests/operator_grants.rs`, `tests/authorization_matrix.rs` | `assets.rs` e `agents.rs` usam `authorization::require` (L) | validade nos limites (relógio injetado), revogação imediata, escopo por tag/site/ativo, operador não concede a si, grant não sobrevive a vínculo revogado/usuário suspenso/organização suspensa, teto respeitado, cross-org, RLS |
| 01R-T6 | Sites e migração do texto livre | Pleno | `src/sites.rs`, `src/assets.rs` (site_id), migração `sites`, `tests/sites.rs` | R-06 (M) | migração idempotente sem perda, nome único por organização, ativo de outra organização não referencia site alheio (FK composta), RLS |
| 01R-T7 | Ciclo de vida do ativo | Pleno | `src/assets.rs`, migração `asset_lifecycle`, `tests/assets_lifecycle.rs` | R-07 (M) | exclusão exige estado `decommissioned` e capacidade; operador sem grant 403; restauração; hostname reutilizável; filtros/ordenação com cursor estável; listagem não vaza excluídos |
| 01R-T8 | Importação/exportação CSV | Pleno | `src/assets_csv.rs`, `tests/assets_csv.rs` | R-08 (M) | injeção de fórmula neutralizada na saída, limite de linhas/bytes, BOM/codificação, dry-run sem efeito, commit atômico, idempotência por chave, linha duplicada de hostname reportada |
| 01R-T9 | Leitura da auditoria | Pleno | `src/audit_read.rs`, migração de índices, `tests/audit_read.rs` | R-09 (M) | leitor/operador 403; administrador da organização só a sua; redação não vaza chaves fora da lista; runtime não consegue UPDATE/DELETE em `audit_events` |
| 01R-T10 | Changelog embutido | Júnior, Pleno | `Tarantula-SERVER/CHANGELOG.md`, `src/http.rs`(Integrador), `Pages/Changelog/Index.vue` | R-10 (S) | sem consulta externa; versão do build real |
| 01R-T11 | WEB das lacunas: Usuários (editar, ver vínculos, último acesso), Segurança (Sessões ativas), Organizações (renomear), Membros (Permissões de operação), Dispositivos (site, filtros, detalhe básico, excluir/restaurar, importar/exportar), Atividade | Pleno WEB | `app/Http/Controllers/{User,Membership,Organization,Asset,Audit}Controller.php`, `ServerApi.php`, `resources/js/Pages/{Users,Assets,Settings,Organizations}/**`, `tests/Feature/**` | R-11 (XL) | testes Laravel com ServerApi falso; erro por campo; nenhum literal de dado; gates visuais: shell 0 px e auditoria de geometria das telas tocadas |
| 01R-T12 | Contrato e cliente independente | Júnior, Pleno | `Tarantula-SERVER/tools/openapi_lint.py`, `tests/contract.rs`, `tests/administration_without_web.rs` | cada rota registrada existe no YAML e vice-versa; fluxo completo sem WEB com login+TOTP (M) | versão principal incompatível recusada, cursor de outra organização recusado, replay idempotente, 412 em edição obsoleta, Problem Details em todo erro |
| 01R-T13 | Dívida de prova da OND-01 | Júnior, Sênior; humano para o TOTP | `Tarantula-WEB/tests/e2e/administration.spec.ts`, `Tarantula-SERVER/tools/pty_recovery.py`, `docs/desenvolvimento/homologacao/07-ond01.md` | E2E no navegador (troca de senha, rotação de TOTP, cookie `Secure` atrás de proxy TLS de laboratório, expiração de 8 h por relógio acelerado, limite por IP); PTY real no Windows (ConPTY) e Linux; dois autenticadores; desbloqueio de 15 min do bootstrap (L) | falha esperada nos casos negativos de cada fluxo; evidência sem segredo |
| 01R-T14 | Revisão final e fechamento | Sênior, Gerente | `docs/STATUS-IMPLEMENTACAO.md`, `docs/DECISOES.md` | achados altos/médios fechados; STATUS com níveis E0–E5; DEC técnicas 114–121 registradas (S) | — |

**Telas WEB que deixam de ser incompletas:** Usuários e permissões, Dispositivos (+ detalhe básico), Segurança (sessões), Organizações, Membros, Atividade recente, Changelog.

**Riscos e provas pendentes.** O Argon2id final exige benchmark no host SERVER alvo (OND-07) — registrar parâmetros provisórios; TOTP e sessão dependem do relógio do host: tratar como requisito de implantação verificado por `doctor` (06-T6); `auth.rs` grande: nenhum refactor amplo, apenas extração de endpoints novos.

---

### 3.2 OND-02 (continuação): AGENT como serviço, enrollment completo, autonomia offline

**Objetivo.** O AGENT existe como serviço instalável, se inscreve de ponta a ponta, mantém identidade e validade renováveis e continua a operar até 30 dias sem o SERVER; o SERVER gerencia AGENTs com dados reais.

**Escopo funcional.**
- Binário `tarantula-agent` (`run`, `enroll`, `status`, `diag`), configuração TOML tipada, supervisor com um worker por organização vinculada, desligamento gracioso, logs rotacionados, serviço Windows (SCM) e systemd.
- Enrollment: o AGENT gera o par de chaves (ECDSA P-256), cria o CSR e envia com o grant a um endpoint HTTPS só com autenticação de servidor; o SERVER valida grant e CSR, emite certificado de cliente com assunto, SAN e EKU definidos pelo SERVER e devolve a cadeia. Chave privada nunca sai do host e é protegida por DPAPI/`systemd-creds`. O modo DEC-091 (certificado emitido por CA externa do operador) continua suportado.
- Renovação online enquanto a identidade for válida; reenrollment autorizado quando vencida/perdida, preservando ID e spool; revogação por vínculo e por identidade.
- Pacote de operação assinado (Ed25519, chave separada da TOTP/artefatos): organização, binding_revision, epoch, validade, atribuições (por ora agendas de status), hashes de modelos, limites; o AGENT verifica e persiste atomicamente antes de confirmar. Política de expiração por organização (DEC-026): suspender operações afetadas (padrão) ou todas.
- Tempo: âncora persistida e protegida, bootstrap, NTS no Linux e Windows, estado `trusted/untrusted/regressed` (DEC-036).
- Disco: limiares de pausa/retomada, reserva para eventos críticos, diagnóstico pós-recuperação (DEC-025); retenção local de eventos já confirmados com recibo autenticado (nunca de pendentes).
- API e WEB de AGENTs: listar/consultar/rotular/revogar, presença derivada, versão, plataforma, expiração do certificado, pendências, estado do tempo; AGENT exclusivo/compartilhado imposto (DEC-030).

**Contratos a congelar.** `agent_session.proto` (v1.x aditivo): `AgentInfo` no hello (versão, SO, arquitetura, capacidades, hashes de modelos), `HeartbeatLoad` (pendências, bytes, espaço livre, estado de tempo, desvio), `RenewalRequest/Response`, `SignedOperationPackage`, códigos de rejeição `TIME_UNTRUSTED`, `PACKAGE_EXPIRED`, `ENROLLMENT_REQUIRED`. Endpoint de enrollment `POST /agent/v1/enroll`. Tabelas: `agent_certificates`, `agent_identities.mode`, `agent_status`, `operation_packages`. API: `GET /organizations/{o}/agents`, `GET .../agents/{id}`, `PATCH` (rótulo), `DELETE .../agents/{id}/binding`, `POST .../agents/{id}/revoke`, `POST .../agents/{id}/re-enrollment-grants`. Regeneração do protobuf em Linux (o `protoc` vendorizado falha no Windows) com verificação “bindings == gerado”.

**Decisões técnicas (recomendação).** Substituir a sessão anterior da mesma identidade com auditoria e rejeição tipada; limiares provisórios de disco; TOML para configuração; certificado com CN `agent:<uuid>` e SAN URI `urn:tarantula:agent:<uuid>` definidos só pelo SERVER (nunca copiados do CSR); algoritmos permitidos ECDSA P-256/Ed25519; lista de fingerprints por identidade no banco, sem CRL; nenhum auto-update de AGENT.

**Decisões de produto.**
| ID | Pergunta | Recomendação |
|---|---|---|
| P-20 | PKI: emissor gerenciado pelo SERVER (intermediária restrita, raiz fora do serviço, ferramenta `tarantula-server pki`) além do modo DEC-091 com CA externa? | sim, os dois modos; sem isso a instalação exige CA corporativa e o enrollment “completo” depende de terceiros |
| P-21 | Validades: certificado, pacote de operação | folha 180 dias com renovação aos 60 restantes; pacote 35 dias renovado a cada sincronização (cobre 30 dias offline + 5 de margem); ambos configuráveis |
| P-22 | Retenção local de eventos confirmados no AGENT | 7 dias após o recibo, configurável, nunca pendentes |
| P-23 | Limiares de espaço | pausar coleta abaixo do maior entre 1 GiB e 10% livres; retomar a 15%; reservar 64 MiB para eventos críticos |
| P-24 | Padrão exclusivo ou compartilhado | exclusivo; compartilhado só se o grant declarar |
| P-25 | Atualização do AGENT | via pacote do SO, sem auto-update na v1; SERVER publica versão mínima |
| P-26 | VMs para ensaios | ver P-70 |

**Dependências e gates.** 01R-T5 (autorização) e T3. Dependências novas candidatas: `toml`, `windows-service`, geração/leitura de X.509 (`rcgen`, `x509-parser` ou RustCrypto `x509-cert`; DEC-108 não aprovou `rcgen` nem como dev-dependency), `sd-notify` (opcional). G1 contratos: fecha com 02-T8 e relatório de dependências; G2 PKI: com 02-T7/T9/T12/T20; G3 tempo: com 02-T14 (E3, com libfaketime e VM); G4: parcial até OND-07.

**Tarefas.**
| ID | Tarefa | Dono | Arquivos principais | Pronto quando | Testes obrigatórios |
|---|---|---|---|---|---|
| 02-T7 | Desenho PKI v1 e modelo de ameaça (`docs/arquitetura/PKI-AGENT.md`) | Gerente, Sênior | docs | decisão P-20/P-21 registrada; campos do certificado, ciclo de vida, custódia da raiz, ferramenta `pki` (M) | revisão do Sênior |
| 02-T8 | Pipeline de regeneração do protobuf em Linux + contrato v1.1 | Pleno | `tools/gen-proto.py`, `protocol/agent_session.proto`, `crates/contracts/**` | `gen-proto` roda no Podman; teste falha se binding ≠ gerado; mensagens v1.1 round-trip (M) | compatibilidade backward/forward, enum desconhecido, tamanho excessivo |
| 02-T9 | PKI no SERVER: `pki init|status|sign|revoke`, `agent_certificates`, endpoint `POST /agent/v1/enroll` (listener HTTPS sem mTLS, com limite de taxa) | Pleno, Sênior (obrigatório) | `src/pki.rs`, `src/agent_enroll_http.rs`, migração `agent_certificates`, `tests/agent_pki.rs` | grant + CSR válidos → cadeia emitida; token consumido atomicamente (XL) | CSR inválido/assinatura errada, algoritmo fora da lista, SAN/EKU solicitados ignorados, grant reutilizado/expirado/revogado, replay, corrida entre dois enrollments, raiz nunca no processo, limite de taxa, resposta perdida recupera o mesmo certificado |
| 02-T10 | Enroll no AGENT e identidade protegida | Pleno | `Tarantula-AGENT/src/identity.rs`, `src/enroll.rs`, migração `0006_identity.sql` | `tarantula-agent enroll --server --token` produz identidade cifrada (DPAPI/systemd-creds), recuperável após queda no meio (L) | queda entre geração e instalação; chave não aparece em disco claro, nem em log/argv; permissões Linux; troca de caminho concorrente |
| 02-T11 | Binário, configuração, supervisor e serviço | Pleno | `Tarantula-AGENT/src/main.rs`, `config.rs`, `supervisor.rs`, `service/{windows,linux}.rs`, `Cargo.toml` | processo sobe como serviço (dev: `sc.exe`/unit), abre os stores por vínculo, encerra com SIGTERM/stop sem perder pendência (XL; dividir em 2) | `kill -9` e reinício preservam pendências; configuração inválida falha fechada; segredo não em argv/ambiente; shutdown durante sync/sonda |
| 02-T12 | SERVER: renovação, revogação de certificado, reenrollment, modo exclusivo/compartilhado, sessão concorrente | Pleno, Sênior | `src/agents.rs` (mínimo), `src/agent_lifecycle.rs`, migração `agent_mode_lifecycle`, `tests/agent_lifecycle.rs` | renovação pela sessão aberta; revogação efetiva no próximo frame; segundo vínculo em AGENT exclusivo recusado (L) | identidade revogada não renova; renovação não estende além da política; certificado vencido exige reenrollment e preserva spool/ID; sessão substituída é auditada |
| 02-T13 | Pacote de operação assinado e política de expiração | Pleno, Sênior | `src/operation_package.rs`, `Tarantula-AGENT/src/package.rs`, migração `operation_packages`, `tests/operation_package.rs` | status schedules passam a vir no pacote; AGENT recusa adulterado/expirado/de outra organização/revisão regressiva (L) | assinatura inválida, chave errada, `not_after` vencido, tempo não confiável, reordenação/replay de pacote antigo, política DEC-026 nos dois modos |
| 02-T14 | Tempo confiável: âncora persistente, bootstrap, NTS no Windows | Pleno | `Tarantula-AGENT/src/trusted_time.rs`, `nts_time.rs`, `time_anchor.rs` | após reboot a execução dependente só retoma com amostra autenticada nova (L) | relógio regressivo (libfaketime/VM), restauração de estado antigo, NTS-KE sem relógio válido (não desabilitar verificação), rotação de material NTS; reboot de VM |
| 02-T15 | Disco, cotas e retenção local pós-recibo | Pleno | `Tarantula-AGENT/src/storage_guard.rs`, `spool.rs` | pausa/retomada por limiares; purga somente de eventos com recibo autenticado (M) | ENOSPC físico em volume pequeno (Podman `--tmpfs size=`), pendência antiga nunca descartada, diagnóstico gravado após recuperar espaço |
| 02-T16 | API e presença de AGENTs | Pleno | `src/agent_admin.rs`, migração `agent_status`, `tests/agent_admin.rs` | R: lista, detalhe, rótulo, revogar, grant de reenrollment, presença online/atrasado/offline (L) | matriz de autorização T-04; leitor vê, não altera; AGENT de outra organização 404; presença não afirma estado do ativo |
| 02-T17 | WEB Agentes | Pleno WEB | `Pages/Agents/Index.vue`, `AgentController.php`, `SettingsLayout.vue`(Integrador), `AppLayout.vue` (rodapé real) | lista, detalhe, assistente de inscrição com comando por SO, revogar/reinscrever; rodapé “N AGENTs conectados” real (L) | testes Laravel; gates visuais |
| 02-T18 | Durabilidade e ACL do armazenamento de artefatos no SERVER Windows (pendência de DEC-082) | Pleno, Sênior | `src/artifacts.rs` | flush de diretório e verificação de ACL na inicialização; recusa raiz com escrita para Users (M) | teste em Windows Server (VM) e Linux |
| 02-T19 | Harness de autonomia offline e início do ensaio de status | Júnior, Pleno | `Tarantula-SERVER/tools/lab-sim/scenarios/offline_*.py`, `docs/desenvolvimento/ond02-verificacao.md` | cenários: SERVER cortado antes do slot, kill -9 em cada ponto, ACK perdido, ENOSPC físico, relógio regressivo, certificado/pacote vencendo, vínculo revogado durante o isolamento; após aprovação inicia o ensaio real de 30 dias só de status em Linux e Windows (L) | resultado PASS/FAIL/NOT_RUN por cenário, sem sucesso fabricado |
| 02-T20 | Revisão independente da OND-02 | Sênior | relatório | PKI, endpoint de enrollment, pacote assinado, custódia de chaves, tempo (M) | arquivo:linha |
| 02-T21 | Fechamento de gates por DEC técnica; atualizar contratos | Gerente | `docs/desenvolvimento/ond02-*.md`, `docs/STATUS-IMPLEMENTACAO.md` | G1–G3 fechados com E2/E3 e G4 parcial declarado (S) | — |

**Telas WEB.** Configurações → Agentes (lista, detalhe, inscrição, revogação); rodapé do shell com contagem real.

**Riscos e provas pendentes.** Escolha de crate X.509/CSR (aprovação e auditoria); endpoint de enrollment é nova superfície exposta (limite de taxa, tamanho, sem enumeração); NTS no Windows e bootstrap sem relógio válido; E4 só em OND-07. 30 dias não são provados na OND-02: apenas o ensaio de status é iniciado.

---

### 3.3 OND-03: coleta, versionamento, diff, retenção, Git/S3

**Objetivo.** Coletar configuração e fatos reais (contra simuladores) por SSH, Telnet, REST e SNMP; guardar, versionar, comparar, reter e exportar; entregar credenciais, agendas e telas correspondentes.

**Escopo funcional.**
- **Mensageria:** outbox/inbox transacionais, publicador e consumidores NATS JetStream (DEC-023), readiness por capacidade, falha do broker mantém entrega pendente (DEC-071).
- **Modelos:** crate compartilhado `Tarantula-SERVER/crates/device-model` (parse estrito com `deny_unknown_fields`, compilação, limites) usado pelo SERVER (validação/publicação) e pelo AGENT (execução). Esquema JSON `tarantula.model/v1`: identificação (fabricante, plataforma, família, faixas de firmware), detecção (banner, prompt, `sysObjectID`, `sysDescr`), transportes preferidos, inicialização de sessão, paginação, fluxos de coleta (`send`/`expect`/`capture` com limites), fatos, normalização (linhas voláteis), sanitização (padrões de redação), ações tipadas (usadas na OND-04), capacidades, limites, referências de fixtures. Registro versionado imutável por hash; ferramenta `tarantula-server models validate|publish|list`; maturidade por entrada: requerido, em desenvolvimento, validado em simulador, validado em equipamento, falha conhecida, não aplicável.
- **Transportes no AGENT:** SSH (russh candidato; chaves de host aprovadas, nunca aceitar mudança silenciosa), Telnet (implementação própria da negociação; desligado por padrão, exige interruptor na organização e no ativo, DEC-038), REST/HTTPS (TLS validado com fixação de CA/fingerprint por ativo, lista de prefixos permitidos do modelo, sem redirecionamento para outro host, extração por ponteiro JSON), SNMP v2c/v3 (GET/GETNEXT/GETBULK com limites, USM auth/priv; v2c só como perfil legado desabilitado por padrão).
- **Credenciais:** perfis por organização (SSH senha/chave, Telnet, SNMP v2c/v3, HTTPS token/basic), segredo somente-escrita, cifrado no SERVER com AES-256-GCM (AAD organização/perfil/revisão), entrega ao AGENT cifrada para a chave de agreement X25519 do próprio AGENT e assinada, cofre local do AGENT (SQLite cifrado por organização) ou cofre externo (HashiCorp Vault/OpenBao KV v2) lido em execução, combinação por organização, validade e política de expiração (DEC-026), vínculo ativo↔credencial com prioridade.
- **Coleta:** job manual (`202` com recibo), lote por filtro (“Sincronizar tudo”), teste de conexão do assistente, agenda de coleta e de fatos (cron de 5 campos com fuso de autoria resolvido em UTC; identidade da ocorrência = hash(organização, ativo, agenda, revisão, instante)), catch-up de uma coleta atual por agenda/ativo, jitter, concorrência por ativo/site/AGENT, arrendamento (lease) e fencing token.
- **Armazenamento:** artefatos locais cifrados no AGENT; envio por gRPC de cliente-streaming retomável em canal separado do stream de controle; SERVER em etapas (staging → validado → finalizado → commit), três representações (bruta cifrada, normalizada, sanitizada) com hashes distintos, dedupe só dentro do ativo/organização; tabelas `config_collections`, `config_versions`, `config_artifacts`, `asset_configuration_state`, `asset_facts`; coleta idêntica registra coleção sem nova versão (REQ-018); chegada tardia ordena por horário observado sem regredir o estado atual.
- **Diff:** motor de linhas com contexto (crate `similar`), modos normalizado e bruto-sanitizado, contadores +/−/~, ocultar voláteis, comparação entre dispositivos, exportar patch unificado.
- **Retenção:** política por organização (idade, quantidade mínima, “manter tudo”, ambas = excluir somente se acima da idade E fora da quantidade), proteção explícita, estimativa antes de salvar, purga em fases auditada, tombstones preservando a cadeia de hashes; idade conta da confirmação central; nunca atinge pendências do AGENT.
- **Git:** destino por organização (URL, branch, credencial no cofre da organização), conteúdo sanitizado, fila persistente com backoff, serialização por destino, sem force-push, divergência visível e não reverte o backup; execução via binário `git` do sistema chamado sem shell, com `GIT_SSH_COMMAND` restrito, host key fixada e hooks desabilitados.
- **S3 opcional:** interface de backend de artefatos com implementação local (padrão) e S3-compatível (SigV4), mesma suíte de contrato.
- **Catálogo inicial** (DEC-113): Cisco IOS/IOS-XE, Fortinet FortiOS, Aruba (AOS-CX, ArubaOS-Switch), Juniper Junos, MikroTik RouterOS, Huawei VRP, SNMP genérico.

**Contratos a congelar.** `docs/arquitetura/CONTRATO-OND-03.md` com: schema do modelo (`protocol/schemas/device-model.v1.schema.json`, gerado do tipo Rust); mensagens `JobAssignment`, `JobUpdate`, `JobResult`, `CredentialBundle`, `ArtifactService.Upload/Resume`; prefixos de evento `TARANTULA_AGENT_COLLECTION_V1` e `TARANTULA_AGENT_FACTS_V1`; OpenAPI de credenciais (`/organizations/{o}/credentials`), coleta (`/assets/{a}/collections`, `/jobs`, `/jobs/{id}/cancel`), versões e diff (`/assets/{a}/versions[/{v}[/content]]`, `/diff`), agendas (`/schedules`, substituindo `/status-schedules`), retenção (`/retention`, `/retention/estimate`, `/versions/{v}/protect`), Git (`/git-destinations`, `/exports`), transporte (`/transport-policy`), chaves de host (`/assets/{a}/host-keys`), armazenamento (`/storage`, instalação), modelos (`/models`).

**Decisões técnicas (recomendação).** Upload de artefatos por RPC gRPC de cliente-streaming em conexão própria no mesmo listener mTLS (um único caminho de identidade; satisfaz “não pelo stream de controle”; difere de “HTTPS separado” da ARQUITETURA apenas na sintaxe, registrar); `git` do sistema; NATS como dependência de instalação do SERVER; SNMP: spike comparando crates existentes com implementação própria de BER+USM sobre `ring`/RustCrypto antes de escolher; SSH: spike de algoritmos legados contra personas Cisco antigas (se a crate não suportar, registrar como limitação conhecida e não alegar compatibilidade); busca de padrão com `regex` (tempo linear).

**Decisões de produto.**
| ID | Pergunta | Recomendação |
|---|---|---|
| P-14 | Quem vê configuração bruta (com segredos)? | administrador da organização e global, com auditoria; operador e leitor veem só a sanitizada |
| P-31 | Exportar conteúdo bruto no Git? | não na v1; só sanitizado |
| P-32 | Política de retenção padrão? | “manter tudo” até a organização configurar (sem exclusão por omissão); estimativa obrigatória antes de ativar purga |
| P-33 | Cofres externos na v1 | HashiCorp Vault KV v2 (compatível com OpenBao) |
| P-34 | Confirmar tabela fabricante × protocolo | ver abaixo; NETCONF fica fora (não consta em DEC-113) |

Tabela inicial de catálogo (todas as entradas começam “em desenvolvimento”):
| Família | SSH CLI | Telnet legado | REST/HTTPS | SNMP |
|---|---|---|---|---|
| Cisco IOS/IOS-XE | sim | sim (opt-in) | RESTCONF opcional, adiado | v2c/v3 |
| Fortinet FortiOS | sim | não | sim (API token) | v2c/v3 |
| Aruba AOS-CX / ArubaOS-Switch | sim | AOS-Switch legado (opt-in) | AOS-CX | v2c/v3 |
| Juniper Junos | sim (`display set`) | não | adiado | v2c/v3 |
| MikroTik RouterOS | sim | não | sim (RouterOS 7) | v2c/v3 |
| Huawei VRP | sim | sim (opt-in) | adiado | v2c/v3 |
| SNMP genérico | não | não | não | v2c/v3 (inventário e status) |

**Dependências e gates.** 01R-T5/T6/T7, 02-T11/T13/T14. Dependências novas candidatas (relatório em 03-T1): `async-nats` 0.50.0 (já inventariada), `russh`, crate SNMP (ou implementação própria), `similar`, `schemars`, `lettre` (só 04), `toml`. G1 contratos e dependências por relatório do Gerente; S3 só após prova do contrato local.

**Tarefas.**
| ID | Tarefa | Dono | Arquivos principais | Pronto quando | Testes obrigatórios |
|---|---|---|---|---|---|
| 03-T1 | CONTRATO-OND-03 + relatório de dependências + spikes (SSH legado, SNMPv3) | Gerente, Sênior | `docs/arquitetura/CONTRATO-OND-03.md`, `docs/desenvolvimento/homologacao/08-dependencias-ond03.md` | contratos congelados; decisões de spike registradas (M) | revisão do Sênior |
| 03-T2 | Outbox/inbox, jobs, NATS JetStream | Pleno, Sênior | `src/outbox.rs`, `src/bus.rs`, `src/jobs.rs`, migrações `outbox_inbox_jobs`, `tests/outbox.rs` | escrita de domínio+auditoria+outbox numa transação; consumidor idempotente (L) | derrubar NATS com trabalho pendente → entrega pendente, não falha fictícia; reiniciar SERVER; mensagem duplicada produz um efeito; readiness por capacidade |
| 03-T3 | Crate `device-model`, registro, CLI de modelos | Pleno | `Tarantula-SERVER/crates/device-model/**`, `src/models.rs`, migração `device_models`, `tests/models.rs` | modelo malformado rejeitado; publicação imutável por hash; evidências anexáveis (L) | chave desconhecida, profundidade/tamanho, regex abusiva, ciclo de herança, versão incompatível, hash divergente |
| 03-T4 | Motor de coleta no AGENT (interpretador de modelos) | Pleno, Sênior | `Tarantula-AGENT/src/collector/{engine,expect,normalize,sanitize}.rs` | executa fluxo `send/expect/capture` com prompt, paginação, timeouts e limites; sem shell (XL) | saída parcial, banner, prompt falso, estouro de limite, injeção por parâmetro, regex de sanitização com fixtures; fuzz do parser de modelo |
| 03-T5 | Transporte SSH + chaves de host | Pleno, Sênior | `Tarantula-AGENT/src/collector/ssh.rs`, `host_keys.rs`, migração AGENT, `src/host_keys.rs` (SERVER), migração | host key conhecida ou aprovada por administrador; mudança → falha e alerta (L) | chave alterada recusada, algoritmo fora da lista, senha errada incrementa limite local, timeout, persona legada (spike) |
| 03-T6 | Transporte Telnet + política de transporte | Pleno, Sênior | `Tarantula-AGENT/src/collector/telnet.rs`, `src/transport_policy.rs`, migração | desligado por padrão; exige organização E ativo; pacote assinado carrega o interruptor (M) | habilitação incompleta bloqueia; negociação malformada; segredo ausente de log; permissão de operação independe do transporte |
| 03-T7 | Transporte REST/HTTPS | Pleno | `Tarantula-AGENT/src/collector/rest.rs` | fixação de CA/fingerprint, prefixos permitidos, sem redirecionamento externo (L) | URL vinda do conteúdo coletado nunca usada, certificado errado, resposta enorme, JSON profundo |
| 03-T8 | Transporte SNMP v2c/v3 | Pleno, Sênior | `Tarantula-AGENT/src/collector/snmp.rs` (ou crate) | walk/bulk com limites e USM; fatos de interfaces e vizinhos (XL) | BER malformado (fuzz), engine time window, auth/priv errados, v2c desabilitado por padrão |
| 03-T9 | Credenciais no SERVER | Pleno, Sênior | `src/credential_profiles.rs`, migração `credential_profiles`, `tests/credential_profiles.rs` | CRUD sem jamais devolver segredo; vínculo ativo↔credencial (L) | segredo ausente de resposta/log/auditoria/idempotência, AAD incorreta falha, IDOR, rotação, RLS |
| 03-T10 | Cofre do AGENT, entrega cifrada, cofre externo, expiração | Pleno, Sênior (obrigatório) | `Tarantula-AGENT/src/vault.rs`, `src/vault_external.rs`, `src/credential_bundle.rs` | local/externo/combinação por organização; vencida → operação afetada suspensa e resultados preservados (XL) | cópia do SQLite sem chave não abre; modo só-externo sem fallback local; vault indisponível bloqueia; credencial vencida não é usada; troca de organização A/B |
| 03-T11 | Artefatos: armazenamento local, upload retomável, finalização | Pleno, Sênior | `Tarantula-AGENT/src/artifacts.rs`, `src/artifact_store.rs` (SERVER), `protocol/artifact.proto`, migração `config_artifacts` | upload interrompido retoma; só o commit libera a pendência local (XL) | corte no meio, bloco corrompido, hash final errado, finalização duplicada, ENOSPC no SERVER, ticket usado por outra organização, órfãos |
| 03-T12 | Ingestão, versões e fatos | Pleno | `src/config_ingest.rs`, `src/config_versions.rs`, migrações, `tests/config_ingest.rs` | coleções, versões, projeção; falhas atualizam o estado observado (L) | coleta idêntica não cria versão e atualiza frescor; chegada tardia não regride; evento replay um efeito; isolamento entre organizações; sanitização sem segredo no derivado |
| 03-T13 | Jobs e coleta manual/lote | Pleno | `src/collections_api.rs`, `src/dispatch.rs`, `Tarantula-AGENT/src/jobs.rs` | `202` com recibo; lease+fencing; cancelamento; progresso (L) | operador sem grant 403; suspensão da organização não cancela trabalho aceito; AGENT offline mantém pendente; resultado incerto não repete |
| 03-T14 | Agendas generalizadas (status, config, fatos) | Pleno, Sênior | `src/schedules.rs`, `Tarantula-AGENT/src/schedule.rs`, migração `schedules` | status TCP migrado; cron/fuso/DST; catch-up de uma execução; identidade determinística (XL) | DST, expressão inválida, revisão regressiva, tombstone, coalescência, SERVER ausente antes do slot |
| 03-T15 | Motor de diff e API de versões | Pleno | `src/diff.rs`, `tests/diff.rs` | normalizado/bruto, contexto, patch, comparação entre dispositivos (M) | arquivo gigante (limite), linhas voláteis, representação não autorizada 403, IDOR de versão |
| 03-T16 | Retenção | Pleno, Sênior | `src/retention.rs`, migração `retention`, `tests/retention.rs` | semântica DEC-027 completa, estimativa e purga em fases (L) | idade E quantidade, protegida sobrevive, referenciada sobrevive, sincronização tardia usa confirmação central, nunca toca pendências do AGENT, purga auditada |
| 03-T17 | Exportação Git | Pleno, Sênior | `src/git_export.rs`, migração `git_destinations`, `tests/git_export.rs` | fila com backoff; divergência não forçada (L) | falha do destino independente do backup; sem segredo no repositório; host key do destino; organizações isoladas; remoto real nunca contatado |
| 03-T18 | Backend S3 opcional | Pleno | `src/artifact_backend.rs`, `src/artifact_s3.rs` | mesma suíte de contrato do local (M) | upload parcial, leitura de outra organização, indisponibilidade não bloqueia padrão |
| 03-T19 | Catálogo inicial de modelos e evidência | Pleno, Júnior | `Tarantula-SERVER/models/**.json`, `tools/lab-sim/run_evidence.py` | 7 famílias com fixtures e evidência E3 por protocolo declarado (XL) | modelos malformados rejeitados; evidência registra persona, digest e hash |
| 03-T20 | WEB: Dispositivos completos, detalhe, diff, “Novo dispositivo” | Pleno WEB | `Pages/Assets/{Index,Show}.vue`, `Components/Diff*.vue`, controllers | abas Configuração/Histórico/Diff/Informações/Interfaces reais (XL) | testes Laravel; gates visuais; foco/teclado do diff |
| 03-T21 | WEB: Credenciais, Agendamentos, Retenção, Integrações, Visão geral | Pleno WEB | `Pages/{Credentials,Schedules}/**`, `Settings/{Retention,Integrations}.vue`, `OverviewController.php` | cartões de jobs/backups/mudanças/fila/fabricantes reais (L) | ídem |
| 03-T22 | Aceite E2E em simuladores | Júnior | `tools/lab-sim/scenarios/accept_ond03.py`, `docs/desenvolvimento/ond03-verificacao.md` | roteiro de QUALIDADE “Aceite do fluxo completo” com falha de autenticação, disco cheio e artefato corrompido; varredura de segredo nos logs (L) | cada falha visível como degradação, nunca sucesso |
| 03-T23 | Revisão do Sênior (parsers, cofre, finalização, retenção) | Sênior | relatório | achados fechados; fuzz dos parsers rodado (M) | arquivo:linha |

**Telas WEB que passam a reais:** Dispositivos (colunas de backup/versões), Detalhe do dispositivo (abas de configuração), Credenciais, Agendamentos (coleta), Configurações → Retenção e Integrações (Git, S3), Visão geral (Jobs 24 h, Backups 24 h, Mudanças de config, Fila de sincronização, Por fabricante).

**Riscos e provas pendentes.** SSH legado (algoritmos antigos) pode não ser atendido pela crate escolhida; qualidade das crates SNMP; eventos de fatos > 64 KiB usam o canal de artefatos; “autor” da mudança só é conhecido para mudanças feitas pelo Tarântula (demais: “externo”); NATS passa a ser dependência operacional (pacotes, backup); o ensaio de 30 dias de coleta só vale depois de estabilizar esta onda.

---

### 3.4 OND-04: políticas, agendas completas, conformidade, correções, alertas

**Objetivo.** Avaliar conformidade de forma explicável, corrigir com segurança (manual e automático, online e offline autorizado) e avisar as pessoas certas.

**Escopo funcional.**
- **Políticas:** rascunho/publicada/retirada, revisões imutáveis, escopo (tags, sites, modelos, toda a organização), modo (alertar; corrigir com aprovação; corrigir automaticamente), frequência de reavaliação, regras (presença/ausência de bloco ou linhas, contagem por regex, comparação de fato tipado), severidade, texto esperado, ação de correção referenciando ação publicada do modelo, exceções com validade (“Ignorar nesta unidade…”), simulação sem efeito, “Importar de referência” (candidatos a regra derivados de um dispositivo), “Gerar política a partir das diferenças”, duplicar, publicar vN+1, histórico com diff e restauração de versão da política.
- **Avaliação:** resultados canônicos (conforme, violação, não aplicável, dados insuficientes, erro), evidência sanitizada com linhas, impressão digital determinística (revisão da política + versão da configuração), disparo após cada ingestão, ao publicar e por agenda; agregados diários para tendência.
- **Mudanças:** estados solicitada → autorizada → preparada → iniciada → verificada/concluída | falhou | incerto; pré-visualização com comandos renderizados (sem segredo), pré-condições e diff esperado; confirmação contextual (motivo, impacto, passo opcional de TOTP); snapshot antes de aplicar; trava por ativo; limite de tentativas/ciclos; verificação por nova coleta + avaliação; ações `restore_config`/`rollback` só onde o modelo declara capacidade.
- **Autorizações:** correção automática por regra com opt-in da organização e da regra; tetos de validade por organização e tipo de ação (DEC-035); escrita offline bloqueada por padrão (DEC-020); autorização assinada com prazo explícito dentro do teto, sem renovação por reinício/retransmissão; Telnet de escrita exige dupla habilitação.
- **Alertas e notificações:** catálogo fixo (AGENT offline, coleta falhando N vezes, falha de autenticação, host key alterada, credencial expirando, certificado do AGENT expirando, disco cheio no AGENT, tempo não confiável, violação crítica, mudança fora de janela, falha de exportação Git, retenção com erro, pacote de operação expirando, backend de artefatos indisponível), ciclo aberto/reconhecido/silenciado até/resolvido automático, deduplicação por impressão digital; canais e-mail (SMTP), webhook genérico (Slack via URL de entrada), resumo diário; entregas com retry/backoff/dead-letter; sino in-app por usuário; logs do AGENT enviados em lote limitado e sanitizado.
- **Agendas:** tipos adicionais (`policy_evaluation`, `retention_purge` interno, rotação de segredo do cofre), executar agora, pausar/retomar/cancelar execução, histórico de execuções, janelas de mudança (apenas sinalizam, não impedem).
- **Relatório de problema:** pacote de diagnóstico sanitizado para download e destino webhook opcional.

**Contratos a congelar.** `CONTRATO-OND-04.md`: schema `tarantula.policy/v1`; resultado de avaliação; máquina de estados e passos de mudança; `WriteAuthorization` assinada; catálogo de alertas e severidades; contrato de canal; eventos `TARANTULA_AGENT_CHANGE_RESULT_V1`, `..._LOG_V1`. OpenAPI: `/policies[...]`, `/policies/{id}/simulate`, `/assets/{a}/compliance`, `/compliance/summary`, `/changes` (+ `/preview`, `/{id}/confirm`, `/{id}/cancel`), `/automation-authorizations`, `/write-ceilings`, `/alerts[...]`, `/notification-channels`, `/notification-rules`, `/notifications`, `/agents/{id}/logs`, `/change-windows`, `/problem-reports`.

**Decisões técnicas (recomendação).** Avaliação por `regex` (tempo linear) com tamanho máximo de entrada; blocos por indentação e delimitadores do modelo; snapshot automático via coleta imediata; ciclo de correção limitado a 3 tentativas por regra/ativo/24 h e então alerta; polling para “ao vivo” dos logs (2 s) em vez de WebSocket via PHP; SMTP/TLS validados, webhook com assinatura HMAC no cabeçalho.

**Decisões de produto.**
| ID | Pergunta | Recomendação |
|---|---|---|
| P-40 | Administrador da organização gerencia políticas, agendas e automações da própria organização? (linha TBD da matriz) | sim; operador não (DEC-074) |
| P-41 | “Janelas de mudança” na v1? | sim, apenas sinalização (alimenta “fora da janela”) |
| P-42 | Reautenticação (TOTP) ao confirmar correção que escreve? | sim, configurável por organização, ligada por padrão |
| P-43 | Webhook/SMTP para rede interna? | permitir por lista de destinos do administrador global; bloquear metadados de nuvem e loopback por padrão |
| P-44 | Canais da v1 | e-mail, webhook genérico (inclui Slack); sem integrações nativas adicionais |
| P-45 | Limiares padrão (AGENT offline após 15 min, coleta com 3 falhas, certificado/credencial em 14 dias) | aceitar como provisórios configuráveis |
| P-46 | Retenção de logs do AGENT, alertas e histórico de status | 30 dias, 365 dias, 90 dias |
| P-47 | Correção automática | desligada por padrão por organização e por regra |

**Dependências e gates.** 03-T12/T13/T14 e 03-T19. Dependência nova: `lettre`. G2/G3: escrita offline só depende de 02-T13/T14.

**Tarefas.**
| ID | Tarefa | Dono | Arquivos principais | Pronto quando | Testes obrigatórios |
|---|---|---|---|---|---|
| 04-T1 | CONTRATO-OND-04 e matriz de permissões completa | Gerente, Sênior | docs | P-40…P-47 respondidos ou provisórios registrados (M) | revisão |
| 04-T2 | Domínio de políticas | Pleno | `src/policies.rs`, migrações, `tests/policies.rs` | ciclo de vida e revisões imutáveis (XL) | revisão publicada não muda; escopo cruzado; regex abusiva rejeitada; RLS |
| 04-T3 | Motor de avaliação | Pleno, Sênior | `src/evaluation.rs`, `tests/evaluation.rs` | resultados canônicos determinísticos, 10 mil ativos × 60 regras dentro do orçamento medido (XL) | dados insuficientes ≠ conforme; reavaliação idêntica; exceção expirada; evidência sem segredo |
| 04-T4 | Simulação e importação de referência | Pleno | `src/policy_simulation.rs` | contagens por regra, afetados paginados, erros de parse (L) | sem efeito colateral, sem I/O de rede |
| 04-T5 | Mudanças/correções no SERVER | Pleno, Sênior (obrigatório) | `src/changes.rs`, migrações `changes`, `tests/changes.rs` | preview→confirm; travas; ciclo limitado (XL) | operador sem grant 403; confirmação divergente do preview recusada; mudança concorrente no ativo; retry da confirmação idempotente |
| 04-T6 | Executor de escrita no AGENT | Pleno, Sênior (obrigatório) | `Tarantula-AGENT/src/collector/actions.rs`, `intent_log.rs`, migração AGENT | intenção gravada antes do envio; incerteza detectada e reconciliada por leitura (XL) | queda após enviar não repete; simulador rejeita comando; aplicação parcial; Telnet sem dupla habilitação recusa |
| 04-T7 | Autorizações de escrita offline e tetos | Pleno, Sênior | `src/write_authorizations.rs`, `Tarantula-AGENT/src/write_gate.rs` | assinada, com prazo ≤ teto, sem renovação por reinício (L) | acima do teto recusada; vencida recusada; tempo não confiável suspende; replay; reconciliação auditada na sincronização |
| 04-T8 | Alertas | Pleno | `src/alerts.rs`, migrações, `tests/alerts.rs` | catálogo completo gerando alertas (L) | deduplicação, silêncio expira, resolução automática, isolamento |
| 04-T9 | Notificações externas | Pleno, Sênior | `src/notifications.rs`, `src/smtp.rs`, `src/webhook.rs` | entregas via outbox com retry e dead-letter (L) | SSRF (lista de destinos), TLS inválido, segredo do canal no cofre, assinatura HMAC, duplicata |
| 04-T10 | Notificações in-app | Pleno | `src/user_notifications.rs` | lidas/não lidas, filtros (M) | privacidade entre usuários |
| 04-T11 | Logs do AGENT | Pleno | `src/agent_logs.rs`, `Tarantula-AGENT/src/log_shipper.rs` | anel limitado, sanitizado, consultável (M) | limite de taxa, redação, retenção |
| 04-T12 | Agendas completas e janelas | Pleno | `src/schedules.rs`, `src/change_windows.rs` | pausar/retomar/cancelar/executar agora (M) | execução em curso cancelável; histórico |
| 04-T13 | WEB Conformidade | Pleno WEB | `Pages/Compliance/**`, aba Conformidade do detalhe, cartões da Visão geral | lista, detalhe, assistente de 3 etapas, simulação, regras, exceções, versões; “Corrigir agora/tudo” com preview/confirm (XL) | testes Laravel; gates visuais |
| 04-T14 | WEB Alertas e logs, Notificações, Agendamentos completo, sino, relatório de problema | Pleno WEB | `Pages/{Alerts,Schedules}/**`, `Settings/Notifications.vue`, `AppLayout.vue` | (L) | ídem |
| 04-T15 | Aceite | Júnior | `tools/lab-sim/scenarios/accept_ond04.py`, `docs/desenvolvimento/ond04-verificacao.md` | determinismo, máquina de estados com falhas injetadas (desconexão no meio da escrita, comando rejeitado), offline autorizado × negado, prevenção de ciclo, SMTP/webhook falsos, carga de avaliação (L) | — |
| 04-T16 | Revisão do Sênior | Sênior | relatório | (M) | — |

**Telas WEB.** Conformidade, Alertas e logs, Agendamentos completo, Configurações → Notificações, sino, “Reportar problema”, abas e cartões de conformidade.

**Riscos e provas pendentes.** Reversão universal é impossível: capacidade `rollback` por modelo, nunca prometida; desempenho da avaliação em 10 mil ativos (medir cedo); o “autor” da mudança continua conhecido apenas para mudanças do Tarântula; SSRF × rede interna (P-43).

---

### 3.5 OND-05: descoberta, topologia, terminal remoto, ferramentas

**Objetivo.** Encontrar ativos nas redes autorizadas, mostrar conexões com proveniência e abrir terminal seguro e auditado.

**Escopo funcional.**
- **Descoberta:** escopos por organização (CIDR permitidos e exclusões, AGENT, protocolos, portas, concorrência, janela, perfis de credencial), execução com limite de hosts e cancelamento, candidatos com evidência (IP, MAC/OUI quando no mesmo L2, `sysObjectID`/`sysDescr`, banners SSH/Telnet, portas abertas, latência), estados novo/conhecido/ignorado/cadastrado, registro idempotente com deduplicação por serial/chassi/IP de gestão (nunca funde organizações; ambiguidade fica explícita). AGENT verifica o escopo no pacote assinado antes de sondar qualquer IP.
- **Ferramentas:** verificador de portas (TCP connect a partir do AGENT, apenas dentro de escopo), scanner, editor de sub-redes (cálculo no cliente, “Criar site com esta rede”).
- **Topologia:** nós (gerenciados e vizinhos não gerenciados), enlaces com origem observada (LLDP/CDP/SNMP), inferida ou manual, confiança, última observação, estado (ativo, obsoleto, em conflito), enlaces manuais com permissão, “Redescobrir” (coleta de vizinhos), grafo paginado/limitado e agrupado por site; utilização % somente se contadores forem coletados (opt-in).
- **Terminal:** `POST /organizations/{o}/assets/{a}/terminal-sessions` (modo leitura ou leitura/escrita, motivo obrigatório) devolve ticket de uso único (60 s) e URL WebSocket; WebSocket diretamente no SERVER pela mesma origem do proxy reverso; relé para o AGENT; PTY sobre SSH (e Telnet bruto); credenciais nunca chegam ao navegador; limites (inatividade, duração, concorrência, taxa de saída); revogação por mudança de vínculo/grant/organização suspensa; reconexão não reabre nem reenvia teclas; gravação opcional cifrada por organização; auditoria de abertura/encerramento sem teclas.

**Contratos a congelar.** `CONTRATO-OND-05.md` com ameaça do terminal; mensagens gRPC `DiscoveryAssignment/Result`, `TerminalOpen/Data/Resize/Close`; evento `TARANTULA_AGENT_DISCOVERY_V1`; OpenAPI de `/discovery-scopes`, `/discovery-runs[/{id}[/candidates]]`, `/discovery-candidates/{id}/register`, `/port-checks`, `/topology/graph`, `/topology/links`, `/topology/refresh`, `/assets/{a}/terminal-sessions`, `/terminal-sessions/{id}[/recording]`, WS `/api/v1/terminal/ws`.

**Decisões técnicas (recomendação).** ICMP apenas por APIs sem privilégio (socket de ping do Linux, `IcmpSendEcho` no Windows); sem varredura SYN bruta; tabela OUI embutida e versionada por ferramenta; xterm.js no navegador com OSC 52 e links desabilitados; verificação de `Origin` igual à URL pública; visualização de topologia com layout calculado no cliente por biblioteca de grafos leve (relatório de dependências).

**Decisões de produto.**
| ID | Pergunta | Recomendação |
|---|---|---|
| P-50 | Modos e limites do terminal | leitura exige `terminal.open`; escrita exige também `change.apply`; motivo obrigatório; inatividade 10 min; máximo 4 h; 3 sessões por usuário; gravação desligada por padrão |
| P-51 | Limites padrão da descoberta | 64 sondas concorrentes por AGENT, 50 hosts/s, máximo 4.096 hosts por execução; janela opcional |
| P-52 | Utilização de enlaces | exibir somente quando coletada; caso contrário omitir |

**Dependências e gates.** 02 e 03 (transportes, vault, jobs), 01R-T5. Dependências novas candidatas: xterm.js, biblioteca de layout de grafo. Sem rede real: descoberta apenas na rede interna isolada do laboratório (seção 4).

**Tarefas.**
| ID | Tarefa | Dono | Arquivos principais | Pronto quando | Testes obrigatórios |
|---|---|---|---|---|---|
| 05-T1 | CONTRATO-OND-05 e modelo de ameaça | Gerente, Sênior | docs | (M) | revisão |
| 05-T2 | Descoberta no SERVER | Pleno, Sênior | `src/discovery.rs`, migrações, `tests/discovery.rs` | escopos, execuções, candidatos, registro idempotente (L) | CIDR fora do escopo bloqueado também com pacote forjado; IPs sobrepostos de organizações não fundem; ambiguidade preservada; grant exigido |
| 05-T3 | Descoberta no AGENT | Pleno, Sênior | `Tarantula-AGENT/src/discovery.rs` | sondas com limites e checagem rígida de escopo (XL) | rede interna do laboratório; cancelamento; limite de taxa respeitado; nenhum acesso fora do escopo |
| 05-T4 | Verificador de portas | Pleno | `src/port_checks.rs`, AGENT | (M) | alvo fora de escopo recusado; timeout |
| 05-T5 | Topologia no SERVER | Pleno | `src/topology.rs`, migrações, `tests/topology.rs` | reconciliação, conflitos, obsolescência, enlaces manuais, grafo limitado (L) | proveniência obrigatória; nome/IP muda sem perder identidade; isolamento entre organizações |
| 05-T6 | WEB Topologia | Pleno WEB | `Pages/Topology/**` | hierárquico e força, painel de seleção, filtros, zoom (XL) | desempenho com 1.000+ nós (nível de detalhe) |
| 05-T7 | Terminal no SERVER | Pleno, Sênior (obrigatório) | `src/terminal.rs`, `src/terminal_ws.rs`, migrações, `tests/terminal.rs` | ticket de uso único, relé, limites, revogação (XL) | ticket reutilizado/expirado/de outra organização; Origin errado; revogação durante sessão; organização suspensa; concorrência; gravação cifrada |
| 05-T8 | Terminal no AGENT | Pleno, Sênior | `Tarantula-AGENT/src/terminal.rs` | PTY SSH e Telnet, sem acesso ao shell do host (L) | queda do stream encerra sessão; entrada limitada; credencial nunca sai |
| 05-T9 | WEB Terminal | Pleno WEB | `Components/Terminal.vue`, aba no detalhe | estados conectando/ativa/encerrada/indisponível offline (L) | sequências de escape hostis tratadas no navegador; reconexão não reenvia |
| 05-T10 | WEB Ferramentas e Vizinhos | Pleno WEB | `Pages/Tools/**`, painel Vizinhos | scanner, verificador, sub-redes reais (L) | — |
| 05-T11 | Aceite | Júnior | `tools/lab-sim/scenarios/accept_ond05.py` | (L) | cenários da seção “Aceite do bloco” de ARQUITETURA |
| 05-T12 | Revisão do Sênior | Sênior | relatório | (M) | — |

**Telas WEB.** Topologia, Ferramentas, aba Terminal e painel Vizinhos do detalhe.

**Riscos e provas pendentes.** Exposição do SERVER ao navegador para WebSocket (proxy reverso obrigatório com a mesma origem); ICMP e ARP variam por SO; fidelidade da topologia depende do que os simuladores publicam; segurança do terminal é o item de maior risco do produto.

---

### 3.6 OND-06: CLI/TUI administrativa completa

**Objetivo.** Administração completa (DEC-029/033) pela API comum, sem WEB e sem acesso direto ao banco.

**Escopo funcional.** Contas de serviço e tokens (escopo ⊆ papel, validade, revogação, exibição única); crate `api-client` tipada; binário `tarantula` (CLI) e TUI cobrindo todas as operações da OpenAPI: instância, organizações, usuários, vínculos, grants, sites, ativos (inclui importar/exportar), credenciais, modelos, AGENTs/inscrição, agendas, jobs, coleta, versões, diff, retenção, Git/S3, políticas, avaliações, mudanças, alertas, notificações, descoberta, topologia, auditoria, diagnóstico (`doctor`, `status`, `sync`). Saída JSON estável, códigos de saída estáveis, sem segredo em argumentos, armazenamento protegido da credencial (Windows DPAPI; Linux arquivo 0600 ou `systemd-creds`). Comandos do próprio SERVER: `doctor`, `config check`, `migrate status`.

**Contratos a congelar.** `CONTRATO-CLI.md` (árvore de comandos, códigos de saída, esquemas JSON, mapa TUI); OpenAPI de `/service-accounts[...]`.

**Decisões técnicas.** Cliente escrito à mão com teste de cobertura gerado a partir da OpenAPI (ferramenta Python `check_parity.py`); `clap` e `ratatui`/`crossterm` (relatório de dependências); TUI usa os mesmos casos de uso do cliente.

**Decisões de produto.** P-60: armazenamento do token em servidores Linux sem keyring (recomendação: arquivo 0600 + `systemd-creds` opcional). P-61: contas de serviço na v1 (recomendação: sim, DEC-041).

**Dependências.** OND-01 a 05 (a cobertura cresce a cada onda); dependências novas: `clap`, `ratatui`, `crossterm`.

**Tarefas.**
| ID | Tarefa | Dono | Arquivos principais | Pronto quando | Testes obrigatórios |
|---|---|---|---|---|---|
| 06-T1 | CONTRATO-CLI | Gerente, Sênior | docs | (M) | revisão |
| 06-T2 | Contas de serviço e tokens | Pleno, Sênior (obrigatório) | `src/service_accounts.rs`, migrações, `tests/service_accounts.rs` | (L) | token só uma vez, hash em repouso, escopo nunca excede o papel, revogação, expiração, IDOR, limite de taxa |
| 06-T3 | `api-client` | Pleno | `Tarantula-SERVER/crates/api-client/**` | (M) | idempotência automática, If-Match, cursor, Problem Details tipado |
| 06-T4 | CLI | Pleno | `Tarantula-SERVER/crates/cli/**` | todas as operações cobertas ou isenção documentada (XL) | código de saída por tipo de erro; segredo não em argv; sem TTY usa token |
| 06-T5 | TUI | Pleno | `crates/cli/src/tui/**` | telas espelham o menu da WEB, formulários, tabelas paginadas (XL) | funciona em conhost, Windows Terminal e SSH; estado nunca só por cor |
| 06-T6 | Comandos do SERVER | Pleno | `src/main.rs`, `src/doctor.rs` | `doctor` sanitizado: versão, dependências, persistência, espaço, certificados, relógio/NTS, migrações, readiness por capacidade (L) | saída sem segredo; sem conexão a ativos |
| 06-T7 | Ferramenta de paridade | Júnior | `tools/check_parity.py` | CI falha se operação sem CLI e TUI e sem isenção (S) | — |
| 06-T8 | Continuidade sem WEB (DEC-033) | Júnior, Sênior | `tests/administration_without_web.rs` (ampliar) | WEB parada: autenticar e alterar todos os domínios; WEB retomada lê os mesmos registros (M) | revogação, isolamento, varredura de segredo em `ps`, histórico, JSON |
| 06-T9 | Revisão do Sênior | Sênior | relatório | (M) | — |
| 06-T10 | WEB Contas de serviço | Pleno WEB | `Pages/ServiceAccounts/**` | (M) | token exibido uma vez |

**Telas WEB.** Contas de serviço (em Usuários).

**Riscos.** TUI completa é grande (reestimar ao início); paridade contínua evita dívida.

---

### 3.7 OND-07: pacotes, matriz de plataformas, escala, homologação

**Objetivo.** Entregar instaláveis, recuperáveis e medidos nas combinações aprovadas; fechar a prova de 30 dias.

**Escopo funcional.** `.deb` (SERVER, AGENT; unit systemd, usuário sem login, diretórios separados), `.msi` (SERVER, AGENT; serviço SCM, ACLs, Server Core), imagem OCI do SERVER (somente leitura, não-root, sem segredos) com exemplo de composição com PostgreSQL e NATS, entrega da WEB (P-08), backup/restauração coordenados, manutenção e upgrade, observabilidade, ferramentas de carga, homologação por combinação, ensaios de 30 dias, revisão de segurança, documentação, verificação final de “Em breve” e dados fictícios.

**Decisões técnicas.** Backup = `pg_dump` formato custom + diretório de artefatos + manifesto SHA-256; chaves nunca no mesmo pacote; restauração em ambiente isolado com despacho desligado até reconciliar; `/metrics` com baixa cardinalidade protegido; logs JSON com correlação; modo manutenção (503 com Retry-After e escrita bloqueada); particionamento por tempo de tabelas de eventos/recibos/auditoria se a medição exigir.

**Decisões de produto.**
| ID | Pergunta | Recomendação |
|---|---|---|
| P-08 | Como a WEB é entregue e em que plataformas? (a matriz DEC-040 cobre só SERVER/AGENT) | imagem OCI (PHP-FPM+nginx) como entrega primária e meta-pacote `.deb` com nginx/php-fpm; Windows para a WEB só se o responsável incluí-lo na matriz |
| P-09 | Licenciamento e assinatura: termos do WiX 7 (OSMF EULA), certificados de assinatura, remoto/licença/releases (PEN-008) | responsável decide; sem isso os artefatos ficam rotulados “sem assinatura/não distribuição” |
| P-70 | Máquinas para a matriz: Ubuntu 24.04/26.04, Windows Server 2025 Std/DC × Core/DE, Windows 11 Pro 25H2/26H2 | fornecer VMs dedicadas (ou ISOs de avaliação) para pelo menos uma máquina por combinação, com permissão de reboot |
| P-71 | Limiares de aceite de desempenho | propor após o primeiro benchmark reproduzível e aprovar antes do aceite |
| P-72 | Política de versão | SemVer; “1.0.0” só após aceite G5 |

**Tarefas.**
| ID | Tarefa | Dono | Arquivos principais | Pronto quando | Testes obrigatórios |
|---|---|---|---|---|---|
| 07-T1 | Decisões de release | Gerente | docs | P-08, P-09, P-72 respondidos (S) | — |
| 07-T2 | `.deb` | Pleno | `packaging/deb/**` | instala, atualiza, remove e preserva dados em Ubuntu 24.04 e 26.04 (L) | permissões, unit, reinício, upgrade, remoção sem apagar dados |
| 07-T3 | `.msi` | Pleno | `packaging/msi/**` | instala em Windows Server 2025 Core/DE e Windows 11 (AGENT) (L) | ACL do diretório de dados, serviço, upgrade, rollback do instalador |
| 07-T4 | OCI do SERVER e da WEB | Pleno | `packaging/oci/**` | não-root, FS somente leitura, healthcheck, volumes explícitos (L) | sem segredo embutido; volume persistente sobrevive |
| 07-T5 | Backup e restauração | Pleno, Sênior | `src/backup.rs`, `tools/restore_drill.py` | restauração exercitada em ambiente isolado; verificador de consistência banco×arquivos (L) | despacho desligado até reconciliar; chaves ausentes no pacote; restaurar não repete trabalhos |
| 07-T6 | Manutenção e upgrade | Pleno | `src/maintenance.rs` | plano de migração, bloqueio de escrita, versão mínima de AGENT (M) | rollback só quando o schema é compatível |
| 07-T7 | Observabilidade | Pleno | `src/metrics.rs`, `Tarantula-AGENT/src/diag.rs` | `/metrics`, logs correlacionados, pacote de diagnóstico do AGENT (M) | sem ID de ativo/usuário como rótulo; sem segredo no pacote |
| 07-T8 | Carga e escala | Pleno, Júnior | `tools/loadgen/**` (frota virtual de AGENTs), `tools/lab-sim/farm/**` | perfis Funcional, Escala central 1k/5k/10k/20k, Dados (50 KiB/250 KiB/2 MiB), Cadência (6/24 h config; 1/5 min status), Offline, Reconexão, Falha/recuperação medidos (XL) | gargalos corrigidos e re-medidos; resultados com hardware e versões registrados |
| 07-T9 | Homologação por combinação | Júnior, Sênior | `docs/desenvolvimento/homologacao/matriz/<combinação>.md` | instalação/serviço, permissões, persistência, reinício, upgrade/recuperação, offline/sincronização, em cada linha da matriz (XL) | PASS/FAIL/BLOCKED/NOT_RUN sem sucesso presumido |
| 07-T10 | Ensaios de 30 dias | Júnior | `docs/desenvolvimento/homologacao/soak-*.md` | ensaio 1 (status, iniciado na OND-02), ensaio 2 (status+coleta, ao estabilizar a 03), ensaio final sobre o release candidate (calendário) | reboots, SERVER ausente, disco, relógio; integridade final por contagem de ocorrências × recibos |
| 07-T11 | Revisão de segurança global | Sênior, Júnior | relatório | `cargo audit`/`cargo deny`, `composer audit`, `npm audit`, varredura de segredos, varredura IDOR automática em toda rota com `{organizationId}`, fuzz de parsers (modelo, BER, Telnet, proto) (L) | — |
| 07-T12 | Documentação | Gerente, Júnior | `docs/operacao/**` | manual de instalação/operação, guia de autoria de modelos, referência de API, runbooks, matriz de compatibilidade gerada (M) | links e comandos verificados |
| 07-T13 | Guardas de “Em breve” e dados fictícios; auditoria visual/acessibilidade final | Júnior, Pleno WEB | `Tarantula-WEB/tests/e2e/no-placeholders.spec.ts`, `tests/Feature/NoMockDataTest.php` | seção 5.2 passando; axe-core, teclado, zoom 200%, contraste (M) | — |
| 07-T14 | Dossiê de aceite | Gerente | `docs/desenvolvimento/homologacao/aceite-v1.md` | cada requisito REQ-001…034 com nível E0–E5 e lacunas; aprovação G5 (M) | — |

**Riscos.** Falta de VMs da matriz impede E4; ensaio de 30 dias é calendário puro; WiX e assinatura dependem de decisão do responsável; escala pode exigir particionamento e índices.

---

## 4. Infraestrutura de laboratório

### 4.1 Regras
Somente loopback e rede Podman `--internal` sem saída; nomes e rótulos `tarantula-lab-*`; segredos sintéticos em `.local/` (ignorado); `down.ps1`/`down.sh` removem só o que levam o rótulo; nenhum host, banco ou repositório real; configurações dos simuladores são fabricadas a partir de documentação pública do fabricante, nunca dumps de clientes.

### 4.2 Componentes e ordem de construção
| Ordem | Componente | Quando | Notas |
|---|---|---|---|
| L0 | Laboratório visual existente (PostgreSQL 18.6, SERVER, WEB, seed) | existe | estender o seed por onda |
| L1 | Scripts de PKI de teste (Python+openssl): raiz, emissora, folhas curtas e longas, certificados vencidos, CSRs inválidos | semana 1 | base de 02-T9/T10/T12 e do `loadgen` |
| L2 | NATS 2.15.1 JetStream (imagem já inventariada), fonte NTS Chrony (existe da OND-00 T7), toxiproxy, libfaketime (imagem do AGENT Linux), volume pequeno para ENOSPC físico | semanas 1–2 | cenários de 02-T14/T15/T19 |
| L3 | Framework `tarantula-sim` (Python, `Tarantula-SERVER/tools/lab-sim/`): servidor SSH (asyncssh), Telnet (negociação RFC 854/855), REST/HTTPS (aiohttp, TLS próprio), agente SNMP v2c/v3 com `snmpsim`; personas dirigidas por arquivos (prompts, paginação, banners, modo enable, saídas, mutação de configuração, `write memory`, atrasos, quedas no meio da escrita) | semanas 1–6 (persona Cisco primeiro) | um contêiner por família; portas fixas em loopback |
| L4 | Personas por família na ordem do catálogo: Cisco IOS/IOS-XE (SSH, Telnet, SNMP), FortiOS (SSH, REST, SNMP), Aruba (REST, SSH, SNMP), Junos (SSH, SNMP), RouterOS (SSH, REST, SNMP), VRP (SSH, Telnet, SNMP), SNMP genérico | 03-T19 | cada persona versionada; dados de vizinhança LLDP/CDP para a topologia |
| L5 | SMTP falso e receptor de webhook (Python), Git remoto (Gitea em contêiner e repositório bare), S3 compatível de licença permissiva (SeaweedFS ou equivalente), OpenBao (compatível com Vault KV v2) | semana da tarefa respectiva | MinIO e AGPL ficam fora do produto e do laboratório padrão (licença) |
| L6 | Rede `--internal` com centenas de personas leves para descoberta e escala; frota virtual de AGENTs (`tools/loadgen`) com PKI em massa | 05 e 07-T8 | executa dentro de Linux (Podman/WSL); sem alegar capacidade física |
| L7 | VMs da matriz (Ubuntu 24.04/26.04, Windows Server 2025 Core/DE, Windows 11) | OND-07 (P-70) | único lugar de E4 |

### 4.3 O que cada simulador comprova (e o que não)
| Simulador | Comprova | Não comprova | Evidência produzida |
|---|---|---|---|
| Persona SSH/Telnet por família | o motor trata prompts, paginação, banners, modos, saídas parciais, quedas e comandos rejeitados **do formato documentado** | que o firmware real se comporta assim | registro de evidência (persona, versão, digest da imagem, hash da fixture, testes aprovados) → matriz “validado em simulador” |
| `snmpsim` | codificação BER, v2c/v3 (USM), limites e tempo de motor | MIBs reais de cada firmware, quirks de agentes | idem |
| REST simulado | fluxo de autenticação, prefixos, limites, JSON | sutilezas da API do fabricante | idem |
| PKI/NTS/toxiproxy/libfaketime | caminhos de falha do AGENT e do SERVER | hardware de relógio, TPM, reboot físico | relatórios de cenário |
| VMs da matriz (L7) | instalação, serviço, ACL, reinício, upgrade por SO | equipamentos de rede | relatórios E4 |
Nada disto produz E5. A matriz de compatibilidade exibe “validado em simulador (persona vX)” e nunca “suportado”.

---

## 5. Critérios de “completo”

### 5.1 Por onda (funcionalidade → teste → evidência)
| Onda | Funcionalidade que precisa existir | Teste | Evidência |
|---|---|---|---|
| 01R | R-01…R-19 da seção 1.3 | suítes `users_profile`, `sessions_api`, `operator_grants`, `authorization_matrix`, `sites`, `assets_lifecycle`, `assets_csv`, `audit_read`, `contract`, `administration_without_web`, E2E de navegador | `07-ond01.md` com E2/E3 e revisão do Sênior |
| 02 | AGENT serviço + enrollment com CSR + renovação/revogação + pacote assinado + tempo + disco | `agent_pki`, `agent_lifecycle`, `operation_package`, cenários offline curtos, processo morto em cada ponto | `ond02-verificacao.md` + início do ensaio de status |
| 03 | coleta pelos quatro protocolos, credenciais, versões, diff, retenção, Git/S3, catálogo | `config_ingest`, `diff`, `retention`, `git_export`, evidência por persona, aceite E2E | `ond03-verificacao.md`, matriz de compatibilidade E3 |
| 04 | políticas, avaliação, correções manual/automática, escrita offline, alertas, notificações | `policies`, `evaluation`, `changes`, `write_authorizations`, `alerts`, `notifications` | `ond04-verificacao.md` |
| 05 | descoberta, topologia, terminal, ferramentas | `discovery`, `topology`, `terminal` com revogação e ticket | `ond05-verificacao.md` |
| 06 | CLI e TUI cobrindo 100% das operações | `check_parity.py`, continuidade sem WEB | `ond06-verificacao.md` |
| 07 | pacotes, backup/restauração, upgrade, métricas, escala, matriz, 30 dias, revisão de segurança | relatórios por combinação, perfis de carga | `aceite-v1.md` |

### 5.2 Remoção de “Em breve” e regra “nenhum dado fictício”
| Marcador atual | Onde | Some em |
|---|---|---|
| Itens do menu desabilitados (Topologia, Conformidade, Credenciais, Ferramentas, Alertas) | `AppLayout.vue` | 05, 04, 03, 05, 04 |
| Seções Retenção, Notificações, Integrações | `SettingsLayout.vue` | 03, 04, 03 |
| Cartões “Em breve” da Visão geral | `Overview/Index.vue`, `OverviewCard.vue` | 03/04 |
| Busca “(em breve)” | `AppLayout.vue` | 01R/03 (P-07) |
| Sino de notificações | `AppLayout.vue` | 04 |
Guardas automáticos (07-T13, mas ligados já em 01R): (1) E2E percorre todas as rotas como administrador global e como leitor e falha se encontrar “Em breve”, `aria-disabled` de navegação que não seja por permissão, ou os literais bloqueados; (2) lista de literais bloqueados extraída do mockup (`core-sw-01`, `acc-sw-17`, `Ana Souza`, `worker-01`, `v0.0.8`, `netops`, `248`, `86%`, `HashiCorp Vault · rede/` …) varrida em `resources/js`, `app`, `lang`; (3) `NoMockDataTest.php` usa `ServerApi` falso com valores sentinela e confirma que cada número/nome renderizado vem da API; (4) estados vazios descrevem a ação disponível, nunca a ausência futura de funcionalidade.

### 5.3 Matriz de completude de CRUD (cada linha precisa de C/R/U/D ou justificativa, API, WEB, CLI, TUI, auditoria, teste)
Instância (R/U) · Organização (C/R/U/suspender) · Usuário (C/R/U/suspender; sem exclusão) · Vínculo (C/R/U/revogar) · Sessão (R/revogar) · Grant de operador (C/R/U/revogar) · Conta de serviço e token (C/R/revogar) · Site (C/R/U/D) · Ativo (C/R/U/excluir lógico/restaurar/importar/exportar) · Credencial (C/R/U/D/rotacionar) · Chave de host (R/aprovar/revogar) · Modelo (publicar/R/aposentar; global) · AGENT (R/U rótulo/revogar/reinscrever) · Grant de enrollment (C/R/revogar) · Agenda (C/R/U/pausar/D) · Job (C/R/cancelar) · Coleta e versão (R/proteger/comparar; purga só por retenção) · Retenção (R/U) · Destino Git (C/R/U/D/testar) · Backend S3 (R/U) · Política e regra (C/R/U/publicar/retirar/duplicar) · Exceção (C/R/D) · Mudança (C/R/confirmar/cancelar) · Autorização automática e teto (C/R/U/revogar) · Alerta (R/reconhecer/silenciar) · Canal e regra de notificação (C/R/U/D/testar) · Notificação in-app (R/marcar) · Janela de mudança (C/R/U/D) · Escopo de descoberta (C/R/U/D) · Execução e candidato (C/R/registrar/ignorar) · Enlace manual (C/R/U/D) · Sessão de terminal (C/R/encerrar) · Relatório de problema (C/R) · Log de AGENT (R) · Auditoria (R) · Material de recuperação (console).

### 5.4 Critérios do produto
1. Todas as linhas de 5.3 cumprem os requisitos; 2. zero marcadores de 5.2; 3. toda operação da OpenAPI tem teste de servidor, matriz de autorização T-04, evento de auditoria, CLI e TUI (paridade); 4. REQ-001…034 com nível E0–E5 e lacunas no dossiê; 5. matriz de compatibilidade só com E3 declarada como tal, nenhum “suportado”; 6. ensaio real de 30 dias aprovado no release candidate, com Linux e Windows; 7. matriz DEC-040 com relatório por combinação; 8. perfis de carga medidos até 20.000 ativos com limites registrados; 9. nenhuma falha alta/média aberta de revisão de segurança; 10. 100% das telas passam nos gates visuais (shell 0 px, geometria, contraste DEC-100, teclado, zoom); 11. restauração de backup exercitada; 12. documentação operacional verificada por execução.

---

## 6. Próximas duas semanas (despacho imediato)

**Pré-condição P-00 (D1, bloqueia o paralelismo seguro).** Pedir ao responsável autorização para um commit baseline do estado atual e para uso de branches/worktrees por trilha (CLAUDE.md proíbe commit sem pedido). Sem isso, trabalhar com trilhas de arquivos disjuntos, backups por cópia e integração diária, e registrar o risco.

**Perguntas ao responsável em D1 (em lote):** P-00, P-01 (política de dependências), P-02 (telas fora do mockup com o mesmo design system), P-10, P-11, P-20/P-21 (para 02-T7), P-03/P-04 (SSO/NetBox: remover do mockup?). Se não houver resposta, seguir as recomendações marcando “provisório”; apenas 02-T9 e 01R-T5 (valores) esperam.

**Trilhas e donos de arquivo (disjuntos):**
| Trilha | Dono | Arquivos exclusivos |
|---|---|---|
| A — identidade | Pleno-1 | `src/users.rs`, `src/sessions.rs`, `src/roles.rs`, `src/audit_read.rs`, migrações 0035–0037, `tests/{users_profile,sessions_api,organization_rename,audit_read}.rs` |
| B — autorização e inventário | Pleno-2 | `src/operator_grants.rs`, `src/authorization.rs`, `src/sites.rs`, `src/assets_csv.rs`, `src/assets.rs`, migrações 0038–0041, testes correspondentes |
| C — AGENT | Pleno-3 | `Tarantula-AGENT/src/{main,config,supervisor,identity,enroll}.rs`, `Tarantula-AGENT/Cargo.toml`, `tools/gen-proto.py` (D1–D3 também edita `protocol/agent_session.proto` e `crates/contracts`, devolvidos ao Integrador no D4) |
| D — WEB | Pleno-1 a partir do D5 (trilha A entra em revisão) | `Pages/Users/**`, `Pages/Settings/Security.vue`, `Pages/Organizations/**`, controllers de User/Organization/Audit/Session |
| E — laboratório | Júnior-1 | `Tarantula-SERVER/tools/lab-sim/**`, `docs/desenvolvimento/lab-sim/**` |
| F — provas e docs | Júnior-2 | `Tarantula-SERVER/tests/migration_checksums.rs`, `CHECKSUMS.sha256`, `tools/openapi_lint.py`, `Tarantula-WEB/tests/e2e/**`, `tools/pty_recovery.py` |
| G — revisão | Sênior | só relatórios |
| Integração | Gerente | `http.rs`, `lib.rs`, `main.rs`, OpenAPI, proto/contratos, Cargo.toml, `routes/web.php`, `ServerApi.php`, `AppLayout.vue`, STATUS, DECISOES |

**Sequência (D1 = sexta 23/10; 02/11 é feriado e fica fora da contagem):**
| Dia | Gerente/Sênior | Pleno-1 (A) | Pleno-2 (B) | Pleno-3 (C) | Júnior-1 (E) | Júnior-2 (F) |
|---|---|---|---|---|---|---|
| D1 | perguntas ao responsável; registrar DEC-114–122 (técnicas); CONTRATO-01R curto; corrigir STATUS | 01R-T2 (RED dos testes) | desenho de grants com Sênior | 02-T8 (pipeline de regeneração do protobuf no Podman) | L1 (PKI de teste) | 01R-T1 (checksums das migrações 0001–0034) |
| D2 | Sênior revisa desenho de grants | 01R-T2 (migração 0035 + `users.rs`) | 01R-T5 (migração 0038, `operator_grants.rs`) | 02-T8 (mensagens v1.1; round-trip) | L2 (NATS, toxiproxy, imagem libfaketime) | `openapi_lint.py` (rota↔YAML) |
| D3 | Integrador aplica fragmentos OpenAPI da trilha A | 01R-T2 completo; entrega OpenAPI de perfil/sessões ao Integrador | 01R-T5 (função central, matriz T-04) | 02-T11 parte 1 (`config.rs`, `main.rs run`, validação negativa) | L3 (esqueleto `tarantula-sim`, persona Cisco SSH) | E2E do navegador: troca de senha |
| D4 | 02-T7 (desenho PKI) com Sênior; devolve proto ao Integrador | 01R-T3 (sessões, migração 0036) | 01R-T5 (testes de validade com relógio injetado) | 02-T11 parte 1 (supervisor, shutdown) | persona Cisco (paginação, enable, comandos de configuração) | E2E: rotação de TOTP |
| D5 | Sênior revisa 0035–0038 | 01R-T3 (IDOR, revogação) | 01R-T5 fechamento + revisão | 02-T11 (kill -9/reinício com pendências) | `snmpsim` v2c/v3 | E2E: cookie Secure + expiração por relógio acelerado |
| D6 | integração e STATUS parcial | 01R-T4 (rename, `GET /roles`) | 01R-T6 (sites + migração de texto livre) | 02-T10 (geração de chave e CSR; armazenamento protegido) | persona Telnet | PTY: console de recuperação (ConPTY/Linux) |
| D7 | decisão das respostas do responsável; congelar P-20/P-21 | WEB (D): perfil/sessões/organizações com ServerApi falso | 01R-T7 (ciclo de vida do ativo) | 02-T10 | persona FortiOS REST | bootstrap: desbloqueio de 15 min com relógio injetado |
| D8 | Sênior revisa 02-T10 e config do AGENT | WEB (D): Segurança/Sessões, Usuários | 01R-T7 + 01R-T8 (CSV) | 02-T11 parte 2 (serviço dev Windows/systemd; logs) | cenários de rede (corte, latência) | `administration_without_web.rs` (início) |
| D9 | gates visuais das telas tocadas | WEB: Organizações, Atividade | WEB (B): grants, sites, dispositivos | 02-T11 fechamento | `run_evidence.py` esqueleto | `administration_without_web.rs` |
| D10 | revisão final da semana; relatório de estado; plano das 2 semanas seguintes (02-T9, T12–T16, 01R-T9–T14) | — | — | — | — | — |

**Definição de pronto no D5:** trilhas A e B com migrações e testes de banco verdes (dono NOSUPERUSER, `TARANTULA_TEST_REQUIRE_DB=1`), revisão do Sênior sobre 0035–0038 sem achado alto/médio, protobuf regenerado em Linux, AGENT executando em primeiro plano com pendências preservadas após `kill -9`. **No D10:** 01R-T1…T8 concluídas (menos WEB restante), 02-T8, T10 e a parte de execução do T11 prontas, persona Cisco e `snmpsim` disponíveis, PKI de teste pronta, E2E de navegador cobrindo as jornadas hoje não verificadas.

**Não reabrir:** DEC-113 (ordem e escopo), DEC-091 (modo de CA externa permanece), DEC-023 (NATS), DEC-044 (armazenamento local padrão, S3 opcional), DEC-017 (modelos JSON + conectores Rust), DEC-099/100/103/104/105 (gates visuais, contraste, navegação móvel, HTTPS, auditoria), DEC-107/110/111 (recuperação e consulta de senhas).

---

## 7. Decisões de produto que bloqueiam o início de cada onda

| Onda | Bloqueia o início | Pode começar com padrão provisório |
|---|---|---|
| Antes de tudo | P-00 (commit baseline/branches) | — |
| 01R | nada impede iniciar; P-10 e P-11 bloqueiam somente o fechamento de 01R-T5 e T7 | P-12, P-13 |
| 02 | P-20 e P-21 bloqueiam 02-T9, T12 e T13; P-01 bloqueia dependências de X.509/TOML/serviço Windows | P-22…P-25 |
| 03 | P-01 (lote de dependências), P-14 (visão da configuração bruta) | P-31 a P-34 |
| 04 | P-40 (quem administra políticas), P-42 (reautenticação), P-43 (SSRF × rede interna) | P-41, P-44…P-47 |
| 05 | P-50 (terminal), P-51 | P-52 |
| 06 | P-61 (contas de serviço na v1) | P-60 |
| 07 | P-08 (entrega da WEB), P-09 (WiX/assinatura/licença), P-70 (VMs) | P-71, P-72 |
| Transversal | P-02 (telas fora do mockup), P-03/P-04/P-05/P-06/P-07 (SSO, NetBox, Bugtracker, atualização, busca) | todas têm recomendação de remover/adiar |

---

### Critical Files for Implementation
- C:\Repositórios\Tarantula\docs\DECISOES.md
- C:\Repositórios\Tarantula\docs\STATUS-IMPLEMENTACAO.md
- C:\Repositórios\Tarantula\Tarantula-SERVER\protocol\admin.openapi.yaml
- C:\Repositórios\Tarantula\Tarantula-SERVER\protocol\agent_session.proto
- C:\Repositórios\Tarantula\Tarantula-SERVER\src\http.rs
