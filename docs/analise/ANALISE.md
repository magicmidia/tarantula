# Análise consolidada do Projeto Tarântula

**Análise:** 06–07/10/2026. **Objeto:** quatro SDDs v0.1 e quatro mockups HTML fornecidos em `temp`. **Natureza:** análise documental e preparação; não auditoria de software implementado.

## 1. Diagnóstico

O material descreve uma plataforma distribuída de gestão de configuração e conformidade com ambição maior que backup de arquivos. A separação WEB / SERVER / AGENT é adequada ao acesso a redes segmentadas e à continuidade local. O desafio principal é transformar propostas extensas em contratos consistentes e em uma primeira entrega verificável.

Os SDDs têm bons fundamentos: conexões iniciadas pelo agente; credenciais referenciadas; persistência antes de confirmação; entrega repetível com deduplicação; separação entre consulta e mutação; modelos declarativos; isolamento por organização; e histórico de configuração preservado. Nenhum desses mecanismos está implementado ou demonstrado neste diretório.

O risco maior está nas lacunas entre documentos: a coleta offline solicitada era adiada; o contrato de sincronização não define todos os efeitos da ordenação tardia; exemplos SQL/Protobuf não são contratos prontos; e o mockup promete funcionalidades que os SDDs restringem ou colocam em fases futuras.

## 2. Inventário e maturidade

| Material | Cobertura | Limite |
|---|---|---|
| SDD-001 | Produto, módulos, stack, segurança, diferenciais, fases | Mistura objetivos, exemplos, recomendações e escolhas ainda abertas |
| SDD-002 | Sessões, PKI, gRPC, execução, artefatos, falhas, HA | Trechos Protobuf não formam ainda pacote compilável/validado |
| SDD-003 | Entidades, índices, tenancy, jobs, projeções, retenção | “Modelo completo” não significa migrations aplicáveis |
| SDD-004 | DeviceModel, Policy, parsing, IR, packs, assinatura e testes | É especificação de linguagem; falta compilador, schemas e fixtures executáveis |
| Mockup aprovado | Aparência, navegação, estados demonstrativos e interações locais | Dados fictícios, runtime de demonstração; não backend funcional |

Situação inicial verificada: somente `temp`, sem `.git`, manifests de aplicação, testes ou serviços. Foram preservadas cópias byte a byte com SHA-256. A [revisão SOL](revisao-sdd-sol.md) fornece achados com linhas de origem. Uma revisão independente Astra Alto acrescentou a preservação explícita do requisito Rust/Python e a validade offline diante de relógio regressivo após reinício; ambos foram incorporados.

## 3. Comparação com referências do domínio

| Referência | Prática relevante | Aplicação ao Tarântula |
|---|---|---|
| RANCID | Coleta periódica, histórico versionado e comunicação de diferenças | Provar primeiro coleta confiável e diff útil; manter exportação interoperável |
| Oxidized | Modelos extensíveis, separação de entradas/saídas e interface/API complementar | Tratar suporte a equipamento como pacote testável; separar coleta e persistência |
| rConfig | Gestão operacional de configurações por dispositivos/comandos/agendamentos e recursos dependentes da edição | Unir inventário, backup, comparação e ações sem multiplicar cadastros |
| Tarântula proposto | Agentes com autonomia offline, políticas determinísticas e evidência rastreável | Diferencial a validar, não capacidade já entregue |

Fontes oficiais estão em [FONTES](FONTES.md). Não foi feito benchmark de execução dos concorrentes, nem equivalência exaustiva entre suas edições.

## 4. Conflitos e correções propostas

| ID | Evidência | Impacto | Tratamento proposto |
|---|---|---|---|
| ANA-001 | SDD-002 §164 desativa agendamento offline; DEC-006 exige desde a primeira versão | Agente só armazenaria resultados de trabalhos já recebidos | Especificar agenda local autorizada e sincronização como núcleo inicial |
| ANA-002 | SDD-001 §§6–7 e SDD-002 §253 dizem Rust; pedido permite Rust/Python | Dois runtimes podem duplicar drivers, regras e distribuição | Resolvido por DEC-012: serviços/coletas Rust, Python auxiliar |
| ANA-003 | SDD-001 §106 sugere várias pastas-raiz; pedido fixa três aplicações + docs | Contratos/SDK podem acabar duplicados | Escolher local único para protocolos e bibliotecas compartilhadas |
| ANA-004 | SDD-001 §15 mostra `zstd(encrypted(configuration))` | Cifra praticamente elimina ganho de compressão | Propor compressão antes de cifra autenticada; limitar decompression bombs |
| ANA-005 | SDD-001 §126 promete não repetir jobs; SDD-002 §5/§69 define at-least-once e incerteza | Pode surgir promessa irreal de execução exatamente uma vez | Garantir deduplicação de dispatch conhecido e reconciliação de escrita incerta |
| ANA-006 | SDD-002 §§61, 73, 115–117 | Fencing no coordenador não cancela comando já aceito pelo equipamento | Validação no agente + bloqueio por ativo + reconciliação; sem retry cego |
| ANA-007 | SDD-002 §§75–76, 83–84 e SDD-003 §§227–233 | ACK prematuro ou metadados sem objeto podem perder backup | ACK após durabilidade definida; finalizar coleção só com artefato íntegro |
| ANA-008 | SDD-002 §§88–93 versus autonomia offline | Credencial efêmera central pode expirar durante isolamento | DEC-021 confirma cofres local/externo e combinação autorizada; validade, revogação e condição de parada permanecem a especificar |
| ANA-009 | SDD-003 §§76–84, 232–239 | Replay antigo pode substituir configuração “atual” ou inflar contagem de versões | Separar coleta, versão e projeção atual; ordenar por identidade/tempo observado confiável |
| ANA-010 | SDD-003 §§154–158, 198–204 | FK por ID isolado pode ligar entidades de organizações diferentes | Testar FKs compostas, autorização e contexto de workers; RLS complementar |
| ANA-011 | SDD-001 §§10/23 versus SDD-004 §§10/15/92 | Sintaxes divergentes e comandos embutidos em exemplo de policy | Escolher gramática canônica; policy referencia ação aprovada de modelo |
| ANA-012 | SDD-001 §107 lista serde_yaml; SDD-004 §8 discute parser | Copiar lista de dependências sem validação congela escolha inadequada | Avaliar parser mantido e safe subset com limites antes de fixar versão |
| ANA-013 | SDD-001 §60 atribui diff ao FlyonUI | Componente de comparação visual não é motor de diff de configuração | Criar contrato de diff textual/normalizado e avaliar renderer adequado |
| ANA-014 | Mockup aprovado menciona Git, Telnet e correção automática | Fidelidade textual pode prometer comportamento não aprovado | DEC-019/037/038 confirmam correção automática, Git opcional e Telnet legado; alinhar texto aos controles/contratos e manter validação funcional separada da aprovação visual |
| ANA-015 | Mockup usa `support.js`, React/ReactDOM e Babel via CDN | Copiar runtime conflita com Vue/Inertia e operação restrita | Portar estrutura/tokens/ativos; não levar runtime demonstrativo para produto |
| ANA-016 | Mockup agrupa “Conforme”, “Falha” e “Sincronizando”; SDD-001 §31 separa estados | Um badge pode ocultar agente offline, dado antigo ou falha de autenticação | Exibir dimensões distintas com proveniência e freshness |
| ANA-017 | SDDs detalham diagnóstico, mas não contrato completo da TUI solicitada | Console pode virar segundo produto com autorização diferente | Definir comandos, API, permissões, formatos e comportamento sem terminal |
| ANA-018 | SDD-001 §§85/126 e SDD-002 §§198–200 | Metas de escala podem ser tomadas como capacidade comprovada | Benchmark com perfil aprovado; não publicar SLA antes da medição |
| ANA-019 | Hash chains e append-only nos SDDs | Cadeia regravável por privilegiado não prova sozinha integridade externa | Definir checkpoints, proteção de chaves e exportação de evidência |
| ANA-020 | Core, Professional e Enterprise são sugestões no SDD-001 §§101–105 | Implementação prematura de licenciamento desvia do núcleo | Aprovar modelo comercial/licença separadamente |
| ANA-021 | Status de avaliação no SDD-004 diferem dos enums SQL do SDD-003 | Dados insuficientes podem virar erro, skip ou conformidade incorretamente | Aprovar enum canônico e mapeamentos explícitos para SQL/API/UI |
| ANA-022 | Estados do agente aparecem com conjuntos diferentes nos SDDs | UI e coordenador podem discordar sobre conectividade/execução | Definir máquina de estados e separar presença, disponibilidade e freshness |
| ANA-023 | Exemplo de limite por etapa no SDD-004 excede o limite global descrito | Um modelo aparentemente válido pode exceder orçamento ou falhar na execução | Schema valida relações entre limites e execução aplica o menor limite pertinente |
| ANA-024 | Canonicalização e DSL têm capacidades adiadas apesar de políticas/diffs dependerem delas | Diferença de parser/modelo pode parecer mudança no ativo | Definir semântica mínima, versões e fixtures antes de comparar/avaliar |
| ANA-025 | Autorização offline com prazo e relógio local entre reinícios | Relógio regressivo pode prolongar uma autorização vencida | PEN-018 e teste de reinício offline sem extensão de validade |

## 5. Arquiteturas a comparar

| Alternativa | Benefícios | Custos/riscos | Parecer |
|---|---|---|---|
| A. Núcleo Rust; Python auxiliar | Um runtime de execução, tipos/concorrência consistentes, menos variações no agente | Maior esforço inicial para protocolos e ecossistema de rede | Aprovada pelo usuário em DEC-012 |
| B. Rust supervisor; workers Python isolados | Aproveita bibliotecas Python para cobertura de dispositivos | IPC, empacotamento, limites de processo, segredos e dois modelos de falha | Considerar se suporte inicial depender concretamente de biblioteca Python |
| C. SERVER/AGENT predominantemente Python | Iteração e acesso ao ecossistema rápidos | Diverge dos SDDs; exige nova avaliação de distribuição, carga e isolamento | Alternativa real, não adotar sem revisão arquitetural |

Não manter duas implementações independentes da mesma DSL. Caso haja worker Python, contratos versionados e limites de processo devem preservar uma única semântica de coleta/política.

## 6. Primeira entrega proposta

O corte mais útil conecta um operador a uma evidência recuperável: cadastrar ativo e acesso, vincular agente, agendar coleta, observar status, coletar também offline, reiniciar o agente, reconectar, visualizar uma coleção única, comparar versões e explicar uma violação de política.

Esse corte exige autenticação/autorização, isolamento de organização, PKI, contratos, persistência, transporte SSH, primeiro modelo testado, armazenamento, diffs básicos, conformidade, UI fiel e operação mínima. DEC-019 ampliou o escopo obrigatório da primeira versão para incluir restauração e correções manuais, além de correções automáticas por regras/permissões previamente definidas. DEC-022 acrescentou terminal remoto pela WEB, descoberta de ativos e topologia à primeira versão. Marketplace, HA completo, CVEs, IA embarcada, graph database e serviços extras continuam fora do corte proposto, sujeitos às decisões específicas de escopo.

O recorte é uma proposta. Os fabricantes iniciais, a lista final de telas e a distribuição por fases dependem de aprovação; nenhuma função explicitamente solicitada deve desaparecer por simplificação.

## 7. Viabilidade da stack WEB

Laravel 13 existe e requer PHP a partir de 8.3. O ambiente tem PHP 8.4.20. O starter Vue oficial atual usa Vue 3 Composition API e Inertia 3, mas inclui shadcn-vue; adotá-lo integralmente entraria em conflito com FlyonUI. A integração oficial FlyonUI/Vue usa inicialização de componentes JavaScript após montagem/navegação. Em Inertia, o lifecycle deverá ser adaptado e testado para evitar listeners duplicados. [Fontes oficiais](FONTES.md).

Recomendação: reutilizar mecanismos Laravel para sessão do navegador, controles HTTP e integração, mantendo autorização final e regras canônicas nos módulos Rust do SERVER conforme DEC-034. WEB e CLI/TUI usam a mesma API; DEC-029/033 exigem administração completa pela CLI/TUI mesmo com backend WEB indisponível. O sistema visual do Tarântula vem do mockup aprovado. DEC-031 aprova Inertia 3, TypeScript e Tailwind CSS 4; versões exatas e verificação da integração continuam em PEN-015.

## 8. Critério para avançar

Concluir decisões que afetam runtime, fronteiras, infraestrutura e autonomia offline; revisar o desenho escrito; transformar o corte escolhido em plano de execução; somente então criar manifests, migrations e código das aplicações.

Esta análise cobre os quatro SDDs e o inventário dos mockups. Não demonstra capacidade de produção, segurança em execução, fidelidade de uma implementação inexistente nem suporte validado a qualquer equipamento físico.
