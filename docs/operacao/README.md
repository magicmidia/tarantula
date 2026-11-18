# Documentação de operação do Tarântula

Manual de instalação, operação, backup, runbooks e referência do Tarântula **0.1.0** (SemVer 0.x até o aceite G5; 1.0.0 só depois: DEC-133, P-72). Os artefatos de instalação (`.deb`, imagens OCI) saem **sem assinatura e não destinados à distribuição**; licença, certificados e repositório remoto continuam com o responsável.

**Leia isto primeiro.** Este manual separa, em cada tema, o que foi **provado** do que **não** foi. As provas foram feitas em banco descartável, contêiner Podman, simulador de laboratório e no Windows 11 do desenvolvedor. **Nenhuma combinação da matriz de plataformas foi homologada em máquina nativa** (P-70, DEC-133), nenhum equipamento físico foi usado e o ensaio de 30 dias não foi executado. Onde uma fonte real não confirma um comando ou valor, o texto diz "não confirmado" em vez de inventar.

## Índice

| Documento | Para quê |
|---|---|
| [ubuntu-26-04-servidor.md](ubuntu-26-04-servidor.md) | **comece aqui para um servidor Ubuntu 26.04 LTS** (o padrão): do zero ao ar, ponta a ponta: dimensionamento sem promessa, rede e firewall, usuários e permissões, NTP, PostgreSQL 18, NATS JetStream, SERVER/WEB/AGENT, proxy TLS, primeiro administrador, backup, upgrade, `purge`, hardening, logs e troubleshooting por sintoma |
| [comando-tarantula.md](comando-tarantula.md) | referência do comando de operação `tarantula` (`status`, `start`, `stop`, `restart`, `logs`, `health`, `doctor`, `config`, `upgrade-check`, `maintenance`, `bootstrap`), do assistente `tarantula setup` e do `tarantula-agentctl`, com códigos de saída |
| [instalacao.md](instalacao.md) | `.deb` (Ubuntu 24.04 e 26.04), imagem OCI, Windows (o que existe e o que não), primeira subida (`migrate`, `bootstrap`, TOTP, lista de senhas assinada), primeiro administrador, inscrição de AGENT, PKI |
| [operacao.md](operacao.md) | systemd, variáveis de ambiente, logs, `/metrics`, diagnóstico do AGENT, modo manutenção, upgrade, SemVer, terminal remoto, busca global |
| [escala.md](escala.md) | limites de escala configuráveis do SERVER (pool do PostgreSQL, espera por conexão, taxa e conexões de inscrição de AGENT): variáveis, faixas, o que continua fixo (07-T8b) |
| [backup-restauracao.md](backup-restauracao.md) | backup coordenado, verificação, restauração isolada, cerca de restauração, reconciliação, checklist de credenciais, ensaio de restauração |
| [runbooks.md](runbooks.md) | recuperação de conta, perda de energia, disco cheio no AGENT, AGENT offline, relógio, rotação de chaves e certificados, suspensão de organização, SERVER/NATS/PostgreSQL indisponíveis, falha de sincronização |
| [autoria-de-modelos.md](autoria-de-modelos.md) | como escrever, validar e registrar um modelo JSON de equipamento (DEC-016, DEC-017) |
| [api.md](api.md) | referência da API administrativa (gerada do OpenAPI), convenções e a CLI `tarantula` |
| [compatibilidade.md](compatibilidade.md) | matriz de plataformas e de fabricantes/modelos por nível de evidência E0 a E5 (gerada), sem afirmar compatibilidade não validada |
| [seguranca-e-limites.md](seguranca-e-limites.md) | modelo de ameaças, isolamento entre organizações, achados da revisão global, dívidas aceitas e o que o produto **não** faz |

Outras fontes que este manual referencia e **não** repete: `docs/DECISOES.md` (o que foi decidido), `docs/arquitetura/` (contratos por onda e tarefa), `docs/desenvolvimento/homologacao/` (relatórios de prova), `docs/STATUS-IMPLEMENTACAO.md` (estado por onda), `packaging/**/README.Debian` (o que o pacote faz).

## Convenções deste manual

- **Provado × não provado.** "Provado" diz onde (teste, contêiner, simulador); "não provado" é uma lista de lacunas, não uma promessa.
- **Níveis de evidência E0 a E5** (definição em [compatibilidade.md](compatibilidade.md)): "compatível" só existe como "validado em simulador" (E3) até haver E5; nenhum E5 existe.
- **Todo comando vem de uma fonte real** do repositório (`--help` ou uso impresso dos binários, `README.Debian`, scripts em `tools/` e `packaging/`, contratos). Valores de exemplo são fictícios (`example.test`, `MINHA-ORG`); marcadores em maiúsculas (`PIN-GUARDADO-FORA-DO-PACOTE`, `HEX64`) você substitui.
- **Números só com fonte.** Quando o texto cita um número medido ou contado, ele traz a marca `[fonte: caminho "trecho"]` (a forma exata: colchete, `fonte:`, caminho a partir da raiz do repositório e, entre aspas, um trecho literal do arquivo), e a verificação confere que o arquivo existe e contém o trecho. Números dentro das tabelas geradas são recalculados pelo gerador.
- **Português**, direto. Decisões citadas por `DEC-xxx` (`docs/DECISOES.md`) e perguntas por `P-xx`.

## Verificar este manual

```bash
python -X utf8 tools/check_docs.py
python -X utf8 tools/check_docs.py --gerar
python -X utf8 tools/check_docs.py --autoteste
```

- Sem argumento, confere os links relativos (arquivo e âncora), cada comando dos blocos `bash` e `powershell` (executável conhecido; subcomandos e opções de `tarantula`, `tarantula-server` e `tarantula-agent` existentes na fonte; scripts que existem), cada variável `TARANTULA_*` citada (existe no código-fonte), os números com fonte, a descrição de toda variável lida pelo código (`docs/operacao/variaveis.json`) e que os trechos gerados estão em dia. Sai com 0 sem violações.
- `--gerar` reescreve os trechos gerados (`<!-- gerado:NOME:inicio -->`): operações da API ([api.md](api.md)), matriz de compatibilidade ([compatibilidade.md](compatibilidade.md)) e variáveis de ambiente ([operacao.md](operacao.md#variáveis-de-ambiente)).
- `--autoteste` planta um link quebrado, uma âncora inexistente, comandos inexistentes, uma variável inexistente, um número sem fonte e uma fonte falsa, e prova que o verificador acusa cada um (e que um arquivo limpo passa).

O verificador **não** executa os comandos: ele prova que o executável, o subcomando e a opção existem na fonte, não que o comando funciona no seu ambiente. A prova de funcionamento é a das suítes e dos relatórios citados em cada seção.

## Estado do produto, em uma frase por área

- **SERVER e AGENT**: funcionais nas fatias descritas em `docs/STATUS-IMPLEMENTACAO.md`; empacotados em `.deb` e imagem, provados em contêiner.
- **Operação do host Ubuntu**: o pacote `tarantula-server` instala o comando `tarantula` (status, start/stop, health, doctor, config, `setup`) e o `tarantula-agent` o `tarantula-agentctl`; provados em contêiner Ubuntu 26.04 com systemd real e **binários de mentira**, não em máquina nativa nem com o SERVER real ([comando-tarantula.md](comando-tarantula.md)).
- **WEB**: Laravel/Inertia/Vue, adaptador do SERVER (autoridade única); `.deb` só no Ubuntu 26.04, imagem OCI nos demais.
- **Windows**: AGENT em primeiro plano, **sem serviço nem `.msi`** (EULA do WiX pendente, DEC-133).
- **Terminal remoto pela WEB**: **somente leitura** na v1 (DEC-137); WebSocket compilado e provado no arame (SERVER real + AGENT falso) e no navegador (SERVER falso), **nunca ligados juntos** com SERVER, AGENT e navegador reais; exige a URL pública da instância configurada e o proxy do WebSocket ([operacao.md](operacao.md#terminal-remoto)).
- **Escala**: milhares de ativos são requisito (DEC-015), mas **não há capacidade medida válida**; a medição disponível achou um gargalo que o produto ainda não corrigiu ([seguranca-e-limites.md](seguranca-e-limites.md)).
