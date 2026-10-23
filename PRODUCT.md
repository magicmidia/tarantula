# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Equipes de operação e administração de redes que precisam acompanhar ativos, configurações, backups, estado operacional e conformidade técnica. O sistema é multi-organização, com dados e permissões isolados.

## Product Purpose

O Projeto Tarântula gerencia ativos de rede, coleta e preserva configurações e estados, mantém histórico de mudanças e apresenta conformidade técnica para apoiar operação e auditoria.

## Positioning

O SERVER centraliza identidade, autorização e coordenação; AGENTs executam coletas locais e continuam coletando e guardando resultados durante perda de comunicação, sincronizando-os quando o SERVER retorna. O catálogo e os conectores devem cobrir fabricantes atuais e permitir extensão para fabricantes e modelos futuros, sem afirmar compatibilidade antes de validá-la.

## Operating Context

Instalações próprias atendem várias organizações. A WEB e a CLI/TUI usam a API e as regras de autorização do SERVER. O acesso aos ativos é realizado pelos AGENTs nos escopos autorizados. A operação inclui ambientes de rede com conectividade intermitente e inventários que podem alcançar milhares de ativos.

## Capabilities and Constraints

- A WEB é uma interface administrativa baseada em Laravel 13, Inertia 3, Vue 3, TypeScript, Tailwind CSS 4 e FlyonUI; o SERVER permanece a autoridade de dados e regras.
- Configurações e resultados locais no SERVER são o armazenamento canônico padrão; armazenamento S3 ou compatível é opcional. Integração Git é exportação opcional e não substitui o histórico central.
- O AGENT continua novas coletas e verificações de estado por até 30 dias sem o SERVER, preservando resultados para sincronização. Isso é um requisito aprovado, ainda não uma capacidade homologada do produto.
- Alterações em ativos obedecem autorização, escopo e validade explícitos; operações reais exigem ambientes de homologação autorizados.
- Compatibilidade com fabricantes, escala, disponibilidade e durabilidade são capacidades a provar, não alegações comerciais confirmadas.

## Brand Commitments

O nome Tarântula e a marca presentes em `docs/referencias/mockups/Tarantula App.dc.html` são referências aprovadas e devem ser preservados. Esse mockup é a autoridade visual escolhida pelo usuário.

## Evidence on Hand

O mockup aprovado registra o nome, a marca e as telas pretendidas. Os SDDs v0.1 em `docs/referencias/sdd` são propostas revisáveis, não comprovação de implementação. As provas T1–T5 usam dados sintéticos e não demonstram comportamento ou homologação do produto.

## Product Principles

- Isolar organizações e aplicar autorização no SERVER.
- Preservar dados pendentes e continuar coleta offline com limites explícitos.
- Estender fabricantes e protocolos sem alegar cobertura não verificada.
- Proteger operações reais e credenciais em cada fronteira de confiança.
- Distinguir decisões aprovadas, propostas, implementação e evidência de teste.
