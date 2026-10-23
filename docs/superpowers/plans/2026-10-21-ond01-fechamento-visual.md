# OND-01 — Fechamento visual da WEB administrativa

**Estado:** plano do Gerente, 21/10/2026, após DEC-092–099. Complementa [o plano OND-01](2026-10-15-01-identidade-web-cadastro.md); não o substitui. Escopo: shell e telas da WEB fiéis ao mockup, mais os pontos de SERVER que as telas exigem. Fora de escopo: coleta, conformidade, backups, topologia, terminal, CLI/TUI (ondas seguintes).

**Autoridade visual:** `docs/referencias/mockups/Tarantula App.dc.html` (shell: linhas 64–105 sidebar/topbar; 106–171 Visão geral; 172–202 Dispositivos; 549–558 Usuários; 561–606 Configurações; 607 rodapé; 616 navegação móvel; tokens nas linhas 14–25). Tokens: `docs/design/assets/tokens.json`. Skill do projeto: `fidelidade-visual`.

## Decisões que governam

DEC-092 shell completo + seletor de organização; DEC-093 telas; DEC-094 Configurações (Segurança, Organizações, Geral); DEC-095 login normalizado; DEC-096 rodapé/fontes locais; DEC-097 recuperação e DEC-098 senhas comprometidas (depois da fatia visual); DEC-099 critério 0,1% e laboratório descartável.

## Regras

- WEB só adapta a API do SERVER; nenhuma regra canônica em PHP. Sem dados fictícios do mockup (contadores, `v0.0.8`, usuários, sites); itens sem backend = desabilitado + “Em breve” ou estado vazio rotulado.
- Sem dependências novas. Sem `support.js`/React do mockup. Marca = SVG de `docs/design/assets`.
- Estados: carregando/vazio/erro/sem permissão, foco visível, teclado, estado nunca só por cor, claro/escuro, confortável/compacto, móvel (navegação inferior).
- Dono único por arquivo; revisão do Sênior obrigatória para a parte de SERVER (migração, login, configuração da instalação).

## Tarefas

| # | Tarefa | Dono | Arquivos (propriedade) | Pronto quando |
|---|---|---|---|---|
| F1 | Laboratório descartável (PostgreSQL 18.6 loopback + SERVER local + dados sintéticos) e harness Playwright de diff mockup × WEB | Júnior | `Tarantula-WEB/playwright.config.ts`, `Tarantula-WEB/tests/visual/**`, `.local/lab/**` (ignorado) | Capturas do mockup em 1440×1000 e 390×844 × claro/escuro × confortável/compacto geradas; WEB acessível em loopback; script de diff reporta % de pixels |
| F2 | Shell: sidebar 10 itens, topbar (período/seletor de organização, densidade, tema, notificações), rodapé com versão real, navegação móvel inferior, tema/densidade persistidos | Pleno | `resources/js/Components/AppLayout.vue`, `resources/js/theme.ts`, `resources/js/app.ts`, `resources/css/app.css`, `resources/views/app.blade.php`, `app/Http/Middleware/HandleInertiaRequests.php` | Diff do shell ≤ 0,1% em todas as variantes; teclado/foco verificados |
| F3 | Telas: Visão geral (dados reais + vazios), Usuários e permissões, Dispositivos (inventário), Configurações (Segurança, Organizações; Geral desabilitada até F4) | Pleno (após F2) | `resources/js/Pages/**`, controllers/rotas correspondentes | Diff por tela ≤ 0,1%; testes Laravel dos novos controllers |
| F4 | SERVER: configuração da instalação (Geral) + login normalizado com migração segura de colisões | Pleno (SERVER), revisão Sênior | `Tarantula-SERVER/src/**`, `migrations/**`, `protocol/admin.openapi.yaml`, testes | Testes PostgreSQL passam; colisões tratadas sem apagar contas; OpenAPI atualizado |
| F5 | Revisão Sênior + comparação renderizada anexada ao `STATUS-IMPLEMENTACAO` | Sênior, Júnior, Gerente | `docs/STATUS-IMPLEMENTACAO.md` | Achados corrigidos; diffs e limites registrados |
| F6 | (Depois) recuperação por material de recuperação (DEC-097) e consulta remota HIBP (DEC-098) | Pleno + Sênior | SERVER | Provas de atomicidade/falha fechada |

F1 e F2 tocam arquivos disjuntos e rodam em paralelo; F3 espera F2; F4 é independente de F2/F3 e pode ser paralelo.
