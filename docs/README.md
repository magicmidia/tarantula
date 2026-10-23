# Documentação do Tarântula

## Autoridade e estado

As instruções e respostas do responsável pelo projeto prevalecem sobre as propostas importadas. Os quatro SDDs originais continuam íntegros: seus títulos com “decisões fechadas” não significam aprovação do projeto.

| Documento | Conteúdo | Estado |
|---|---|---|
| [DECISOES](DECISOES.md) | Registro de aprovações e perguntas abertas | Fonte das decisões atuais |
| [ANALISE](analise/ANALISE.md) | Diagnóstico geral, conflitos e alternativas | Análise técnica |
| [REQUISITOS](analise/REQUISITOS.md) | Capacidades, rastreabilidade e critérios de aceite | Proposta, salvo requisitos confirmados |
| [ARQUITETURA](arquitetura/ARQUITETURA.md) | Limites, contratos, dados e operação offline | Desenho aprovado em DEC-041; execução parcial em andamento |
| [QUALIDADE](desenvolvimento/QUALIDADE.md) | Segurança, testes, operação e condições de entrega | Proposta para revisão |
| [IA](desenvolvimento/IA.md) | Skills, MCPs, papéis e estado de configuração | Preparação do desenvolvimento |
| [CLAUDE-CODE](desenvolvimento/CLAUDE-CODE.md) | Equipe Fable/Opus/Sonnet/Haiku, agentes, permissões, MCPs e skills no Claude Code | Configuração de 21/10/2026, paralela ao Codex |
| [AMBIENTE-HOMOLOGACAO](desenvolvimento/AMBIENTE-HOMOLOGACAO.md) | Laragon/WSL, inventário e fronteiras dos testes | Uso aprovado em DEC-042; gate básico Ubuntu WSL2 PASS em T1 |
| [Plano mestre](superpowers/plans/2026-10-13-plano-mestre.md) | Sequência OND-00 a OND-07, dependências e gates | Aprovado em DEC-043; OND-00 em execução |
| [Plano 00](superpowers/plans/2026-10-13-00-fundacoes-homologacao.md) | Oito tarefas executáveis de fundações/provas Laragon/WSL | Aprovado em DEC-043; T1–T3 concluídas/revisadas, T4–T8 pendentes |
| [REFERENCIA-VISUAL](design/REFERENCIA-VISUAL.md) | Identidade, tokens, telas e fidelidade | Referência escolhida pelo usuário |
| [FONTES](analise/FONTES.md) | Fontes técnicas consultadas e limites | Evidências |
| [VALIDACAO](analise/VALIDACAO.md) | Registro histórico da preparação e seus limites | Documento histórico; consulte STATUS-IMPLEMENTACAO para código atual |
| [STATUS-IMPLEMENTACAO](STATUS-IMPLEMENTACAO.md) | Código funcional confirmado, testes executados e pendências por onda | Fatia inicial SERVER/WEB entregue; produto em andamento |

## Referências preservadas

- [SDD-001: visão do produto](referencias/sdd/SDD-001-visao-produto.md).
- [SDD-002: arquitetura e protocolo](referencias/sdd/SDD-002-arquitetura-protocolo.md).
- [SDD-003: modelo relacional](referencias/sdd/SDD-003-modelo-relacional.md).
- [SDD-004: modelos e políticas](referencias/sdd/SDD-004-modelos-politicas.md).
- [Mockup principal](<referencias/mockups/Tarantula App.dc.html>).
- [Identidade visual](<referencias/mockups/Tarantula Identidade Visual.dc.html>).
- [Versão anterior](<referencias/mockups/Tarantula App v1.dc.html>) e [estudos de marca](<referencias/mockups/Tarantula Marca - Opcoes.dc.html>): referências históricas.
- [Manifesto de origem e SHA-256](referencias/manifesto.json).

As cópias de referência são snapshots; a especificação evolutiva fica nos documentos acima. Não editar snapshots para aparentar que uma correção já existia no material original.
