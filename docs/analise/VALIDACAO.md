# Evidências da preparação

Consolidação em **07/10/2026**. Esta evidência cobre documentos, referências e ferramentas de desenvolvimento; não comprova uma aplicação implementada.

| Verificação | Resultado |
|---|---|
| Originais e cópias | Dez entradas do manifesto verificadas byte a byte e por SHA-256; quatro SDDs e seis membros do ZIP |
| Estrutura | `docs`, `Tarantula-WEB`, `Tarantula-SERVER`, `Tarantula-AGENT` organizados; READMEs explicitam limites e pendências |
| TOML | Cinco arquivos parseados; quatro agentes com os modelos pedidos e esforço `high`; sem perfis ignorados na configuração local |
| Skills | Cinco fontes solicitadas já instaladas e reutilizadas; quatro diretórios de skills referenciados localmente e Superpowers pelo plugin existente |
| Context7 | Resolução de Laravel e consulta ao branch 13.x sobre Boost bem-sucedidas |
| Graphify | 95 conceitos, 147 relações, 14 comunidades; sem relação com endpoint ausente, duplicada ou para si mesma |
| MCP Graphify | `initialize`, `list_tools`, `graph_stats` e `query_graph` executados com o command/args da configuração local |
| Codex | Carregamento automático do MCP e dos papéis pelo chat não confirmado; consulta CLI não encontrou entrada local. Configuração global não alterada |
| Mockup | Dashboard claro/escuro, dispositivos desktop e dashboard móvel renderizados e inspecionados; sem erro JavaScript de página observado |
| Ativos visuais | Três SVGs XML válidos e tokens extraídos da fonte aprovada |
| Scripts | Sintaxe Python conferida; `node --check` passou no capturador; preservação e consultas verificadas por execução |
| Produto | Sem scaffold, build de aplicação, migrations, conexão a equipamento ou teste de produção nesta etapa |

O [registro verificável](validacao-preparacao.json) contém contagens e escopo da última execução do script de preparação. O complemento de 09/10/2026 abaixo registra uma conferência posterior em modo somente leitura, sem regravar esse JSON. Links locais foram conferidos apenas quanto à existência dos arquivos; isso não valida cada âncora nem links externos.

## Revisão independente

SOL Alto examinou os quatro SDDs e produziu a [revisão com linhas de origem](revisao-sdd-sol.md), além da extração semântica do grafo. O texto original permanece intacto mesmo quando contradiz uma decisão posterior do usuário.

Astra Alto revisou a análise, arquitetura, qualidade, decisões e configuração. Identificou dois pontos: preservar explicitamente Rust/Python como requisito e tratar validade offline com relógio regressivo após reinício. DEC-011 e PEN-018, acompanhadas de ajustes em arquitetura/qualidade, resolveram ambos; a conferência posterior não encontrou pendências nesse escopo. Essa revisão não aprova as escolhas arquiteturais em nome do usuário.

## Complemento de revisão — 09/10/2026

Delegação autorizada em DEC-032. Astra Alto priorizou as decisões ainda necessárias sem encontrar contradição material entre as aprovações; recomendou esclarecer a continuidade da CLI/TUI diante de indisponibilidade do backend de gestão da WEB e reunir os demais detalhes em propostas técnicas revisáveis. SOL Alto conferiu os oito documentos ativos solicitados, além do registro de decisões e instruções, contra DEC-023 a DEC-032 e não encontrou conflito substantivo. Nenhum dos revisores alterou arquivos ou aprovou arquitetura em nome do usuário.

LUNA Alto realizou conferências documentais somente de leitura, reutilizando os critérios do verificador existente sem executá-lo, pois ele grava um JSON. Na conferência: 20 Markdown ativos, 103 links locais com destinos existentes, 32 IDs únicos na tabela de decisões, 184 referências DEC conhecidas e 10 entradas do manifesto correspondentes às fontes, tamanhos e SHA-256. O parser foi corrigido durante a própria conferência para respeitar destinos com espaços delimitados por `<...>`; os cinco apontamentos iniciais eram falsos positivos. Nenhuma falha real permaneceu.

Os despachos especificaram `gpt-6-astra`, `gpt-6-sol` e `gpt-6-luna`, todos com esforço `high`. Esses resultados são evidência documental, não testes de funcionalidades, durabilidade offline, isolamento implementado ou compatibilidade da stack. Esta seção e o registro dos resultados foram adicionados após a conferência; as contagens descrevem a fotografia conferida pelos agentes.

## Complemento de continuidade administrativa — 13/10/2026

A resposta B à pergunta 23 foi registrada em DEC-033 e refletida em arquitetura, instruções, requisitos, qualidade e READMEs de WEB/SERVER. Astra Alto apresentou as alternativas técnicas A/B para autoridade administrativa única, mantendo explícito seu estado de proposta. SOL Alto revisou os documentos afetados e não encontrou conflito material: administração efetiva por CLI/TUI independe do backend WEB no requisito, enquanto organização técnica permanece sujeita à aprovação. As verificações dos fluxos de parada/retorno continuam critérios de aceite futuros; nenhum teste de aplicação ou mecanismo de disponibilidade foi executado. As conferências mecânicas e contagens de 09/10/2026 acima permanecem a fotografia daquela revisão.

Após a resposta A à pergunta 24, DEC-034 aprovou o núcleo integrado. A documentação ativa e o diagrama foram alinhados à autoridade única no SERVER. SOL Alto encontrou duas referências explicativas desatualizadas em DECISOES, que foram corrigidas: propriedade técnica/autoridade já aprovadas e detalhes de autenticação/implementação ainda pendentes. A conferência foi documental; testes de produto continuam futuros. A proposta de confiança offline elaborada por Astra permanece sujeita à aprovação.

Na revisão focal posterior de DEC-035 a DEC-038, SOL Alto não encontrou conflito material: teto/prazo de escrita, suspensão por tempo não confiável, Git opcional e Telnet legado permanecem alinhados nos documentos ativos e no roadmap da primeira versão. Habilitar Telnet continua distinto de autorizar escrita. A modalidade nativa/contêiner permanece proposta de implantação; nenhum teste de produto foi executado por essa revisão.

## Conferência da proposta de plataformas — 13/10/2026

DEC-039 registrou a resposta A à pergunta 29: instalação nativa Linux/Windows para SERVER/AGENT e contêiner Linux opcional para SERVER. A matriz de sistemas/versões/CPUs da pergunta 30 foi preparada por Astra Alto e incorporada como proposta em ARQUITETURA, com fontes oficiais conferidas pelo coordenador. SOL Alto revisou a matriz contra DEC-018/039 e FONTES sem conflito material ou aprovação implícita de pacotes/runtime. Uma verificação local confirmou leitura UTF-8 sem caracteres de substituição nos três documentos alterados (ARQUITETURA, FONTES e IA), marcação de proposta e referência a DEC-039. Nenhum build, instalação ou teste de plataforma foi executado; a matriz aguarda resposta do usuário.

## Matriz aprovada e desenho consolidado — 13/10/2026

A resposta A à pergunta 30 foi registrada em DEC-040, com matriz x86_64 refletida em instruções, arquitetura, requisitos, qualidade, fontes, IA e READMEs. LUNA Alto conferiu dez Markdown e seus links locais, sem contradição ou destino quebrado; ARM64 não foi incluído, macOS permanece futuro e validação de plataforma continua pendente.

Astra Alto elaborou as propostas de contratos/isolamento e de confiança offline, depois revisou o desenho consolidado. Solicitou duas precisões, corrigidas pelo coordenador: indisponibilidade do cofre é distinta de expiração; prazo/cancelamento local não desfaz efeito já iniciado no equipamento. SOL Alto retornou relatório sem bloqueador material contra decisões, requisitos, qualidade e referência visual; o turno terminou posteriormente por limite de uso, sem invalidar ou ampliar o relatório já recebido. Nenhum revisor alterou arquivos ou aprovou escolhas em nome do usuário. O desenho aguardava aprovação conjunta antes da resposta à pergunta 31, depois registrada em DEC-041. Bibliotecas/versões, fonte temporal, credenciais, laboratório e capacidade operacional ainda exigem provas e testes previstos no plano.

Conferência mecânica posterior do coordenador, somente leitura: 16 Markdown ativos (raiz, READMEs dos componentes e docs, excluindo referências preservadas), 109 links locais com destinos existentes e 40 IDs de decisão únicos; UTF-8 sem caracteres de substituição e ausência de marcadores de conflito. Destinos foram verificados, não âncoras internas ou disponibilidade remota. Nenhum teste de produto foi executado. A solicitação de exibição de ARQUITETURA no painel retornou `queued`, não confirmação de aba aberta.

## Aprovação e inspeção Laragon/WSL — 13/10/2026

DEC-041 registrou aprovação do desenho; DEC-042 incluiu Laragon/WSL como ambientes auxiliares. DEC-043 aprovou os planos mestre e 00. T1, executada por SOL/high e revisada por LUNA/high, confirmou Ubuntu 26.04 LTS x86_64, mount `/mnt/c` legível e runtime privado ext4 com modo 700 e escrita/leitura temporária. O erro `0x800705aa` foi histórico após a nova tentativa com evidência atual de recursos. Rust/OCI Linux, serviços, dependências e produto não foram validados. Nenhuma instalação ou mudança global ocorreu; o relatório `desenvolvimento/homologacao/00-ambiente.md` preserva comandos, limites e resultados.

Astra Alto escreveu e autorrevisou plano mestre e plano 00 (oito tarefas), com propriedade exclusiva; depois liberou os arquivos ao coordenador. Ajustes de revisão definiram comandos npm literais, testes de fronteira compatíveis com as assinaturas e transferência sequencial de ownership da crate de prova. DEC-032 autoriza execução delegada; DEC-043 aprovou os planos e permitiu LUNA/high em substituição a Terra/high somente para OND-00, com revisão SOL/high. LUNA conferiu a consistência de DEC-041/042 e apontou duas frases históricas que pareciam atuais; foram marcadas como estado anterior à pergunta 31.

**Snapshot histórico de 14/10/2026; não representa o estado atual das provas.** A validação documental dessa data registrou 143 links, JSON de dependências válido e os status então observados. Para a rechecagem posterior e estados atuais T1–T8, consulte a [conclusão de homologação](../desenvolvimento/homologacao/06-conclusao.md); para execução condicionada das próximas ondas, consulte o [plano mestre](../superpowers/plans/2026-10-13-plano-mestre.md).

## Reprodução

Na raiz do projeto:

```powershell
rtk proxy python -X utf8 docs/desenvolvimento/verificar-preparacao.py
rtk proxy node --check docs/desenvolvimento/capturar-mockup.cjs
rtk proxy python -X utf8 docs/desenvolvimento/verificar-mcp.py
```

O teste MCP e a captura exigiram a execução de subprocessos fora do sandbox do shell Windows nesta sessão; as aprovações foram específicas e não mudaram permissões persistentes. Os scripts usam runtimes já existentes nesta máquina. Nova máquina exige ajustar caminhos e instalar versões compatíveis; não houve instalação silenciosa de dependências.

Exports do grafo e resultado do MCP ficam em `graphify-out`, excluído de versionamento. As referências, decisões, análise e esta evidência ficam em `docs`. Um grafo consultável resume relações; não substitui a leitura da evidência original ou as decisões atuais.
