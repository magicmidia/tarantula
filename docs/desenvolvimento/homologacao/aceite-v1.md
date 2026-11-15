# Dossiê de aceite da v1 (07-T14), rascunho de 13/11/2026

Estado: **rascunho do Gerente, sem aprovação G5.** O nível é o maior **provado** (E0 documentado; E1 compila; E2 teste automatizado; E3 simulador de laboratório; E4 combinação real da matriz DEC-040; E5 equipamento físico, nunca declarado). Nenhum requisito tem E4 ou E5: não há VM da matriz (P-70) nem equipamento autorizado. "Compatível" só existe como "validado em simulador" (DEC-113). Fontes: `docs/STATUS-IMPLEMENTACAO.md`, `docs/arquitetura/ond0*/`, `docs/desenvolvimento/ond0*-verificacao.md`, `docs/desenvolvimento/homologacao/`. Requisitos em `docs/analise/REQUISITOS.md`.

## Quadro por requisito

| REQ | Nível | Lacuna (o que não foi provado) |
|---|---|---|
| 001 Três aplicações e docs | E2 | `check_docs.py` e `verificar.py` cobrem estrutura; sem auditoria externa |
| 002 Pilha WEB | E2 | phpunit, typecheck, build e pint verdes; sem WEB em produção real |
| 003 Configuração e histórico por ativo | E3 | catálogo contra personas (59 fluxos); sem equipamento físico |
| 004 Backup manual e agendado | E3 | agendas e coleta provadas em laboratório; ensaio contínuo de 30 dias não feito |
| 005 Status e conformidade | E3 | avaliação em Rust e aceite OND-04 (item 3–6 "parcial"); sem escala medida |
| 006 Administração pela WEB, autoridade no SERVER | E2 | tela WEB de manutenção e API/CLI da liberação da cerca existem (07-T16/T17); backup/restauração continuam só no console |
| 007 CLI/TUI completa, com WEB indisponível | E2 | paridade 278 operações, 7 isenções (DEC-132); TUI/CLI só em E2, sem terminal Linux nativo da matriz |
| 008 30 dias offline | E2 | AGENT offline provado por suítes e E3 curtos; **ensaio de 30 dias (07-T10) não executado** |
| 009 Persistência e replay | E2 | falha de energia/disco real não exercida; ENOSPC físico só no tmpfs Linux |
| 010 Sincronização idempotente | E2 | ACK perdido e replay só em Rust; fora do laboratório |
| 011 Artefatos grandes | E2 | retomada verificada por testes; sem artefato real de equipamento |
| 012 mTLS e enrollment | E2 | gRPC/mTLS real entre processos; sem PKI de produção nem Windows Server |
| 013 Credenciais (cofre local/externo) | E2 | cofre externo só simulado; expiração offline vencida não reexecutada no laboratório |
| 014 Modelos e conectores híbridos | E3 | só modelos `validated_simulator`; 26 entradas `validated_simulator` registradas (07-T15a); aplicar ao banco é ato do operador |
| 015 Policy sem execução arbitrária | E2 | fuzz sem pânico (07-T11) |
| 016 Isolamento entre organizações | E2 | IDOR em 232 operações sem vazamento; RLS e papéis provados por testes de banco; sem auditoria independente |
| 017 Auditoria e cadeia de evidência | E2 | adulteração sob ameaça avançada não provada |
| 018 Coleta repetida sem revisão nova | E3 | provado em laboratório e suítes |
| 019 Quotas e degradação | E2 | volume cheio fecha coleta, descoberta, port_check e change.apply com `failed storage_full` (03-T5b/T5c; ENOSPC físico em Linux tmpfs); heartbeat sem estado de armazenamento; disco cheio no Windows não executado |
| 020 Fidelidade visual | E1 | comparação renderizada parcial; itens novos (busca, KPIs) sem comparação |
| 021 Acessibilidade e teclado | E2 | axe-core 0 violações serious/critical; leitor de tela real não testado |
| 022 Restauração e correções manual/automática, escrita offline | E3 | escrita e correção só em simulador (assinador ligado só em laboratório); correção automática sem prova de laboratório; nenhum equipamento real |
| 023 API versionada | E2 | lint OpenAPI 0 violações; paridade rota↔contrato |
| 024 Desenvolvimento assistido por IA | E0 | papéis e skills documentados; resultado de ferramenta não vale como aprovação |
| 025 Milhares de ativos | E2 | 5k AGENTs ok; **10k satura (causa dominante medida: relé `wslrelay` e durabilidade em disco, n=2 a 4, host compartilhado), 20k impedido neste host**; limites de inscrição agora configuráveis (07-T8b); sem medição em AGENT real nem Linux/OCI |
| 026 Todos os fabricantes e extensão | E3 | 7 famílias, 11 modelos, nenhum físico; "todos os fabricantes" não é afirmado |
| 027 Matriz de plataformas | E1 | pacotes OCI e `.deb` compilam e instalam sob teste; **nenhuma VM da matriz (E4 ausente)**; `.msi` fora (EULA WiX); sem assinatura (P-09) |
| 028 Terminal remoto pela WEB | E3 | somente leitura na v1 (DEC-132/135); escrita fora; WebSocket real provado em laboratório; Telnet não existe no terminal |
| 029 Descoberta | E3 | simulador/laboratório apenas; nenhuma rede real |
| 030 Topologia | E3 | idem; `chassis_id` (05-D1) aberto |
| 031 Retenção | E2 | retenção removendo versões antigas (carência 24 h) só em Rust |
| 032 Tempo não confiável | E3 | relógio regressivo e NTS provados em E3; tolerância de 60 s pode não cobrir `source_uncertainty` até 60 s (hipótese) |
| 033 Integração Git | E2 | só contra repositório local; sem remoto real (proibido) |
| 034 Telnet opcional | E3 | desligado por padrão; compatibilidade só em persona |

## Gate G5

**Não aprovado.** Condições abertas: (1) VMs da matriz e homologação por combinação (07-T9); (2) ensaios de 30 dias (07-T10); (3) 10.000 e 20.000 AGENTs sem prova; (4) validação em equipamento físico (E5, fora do escopo autorizado); (5) assinatura de pacotes (P-09) e `.msi`; (6) decisão do responsável sobre lacunas de produto listadas no STATUS (tela WEB de manutenção, operação administrativa de backup/liberação, estado "retido" na UI).

## Falhas conhecidas no HEAD

- Fechados em 14/11/2026 (FIX7, FULLVOL, CHG-ALERT): `lab_write_t15` 7/7, `artifact_corrupt`, disco cheio, alertas `change_*`. Continuam: organização suspensa não gera alerta de mudança (DEC-067); `partial_effect` é conservador.
- Riscos aceitos com prazo (DEC-136): RUSTSEC-2023-0071 (`rsa` via `russh`) e RUSTSEC-2026-0459 (`libsqlite3-sys`), a reavaliar antes do 1.0.0.

## Resultado do `run --completo`

14/11/2026, HEAD pós-CHG-ALERT: VERDE COM RESSALVAS, 4683 passam, 0 falham, 6 ignorados, 24 puladas e 4 impedidas (laboratório de personas parado, volume pequeno, DST, SNMP real). Detalhe na seção "Onda 7 — fechamento" de `docs/STATUS-IMPLEMENTACAO.md`.
