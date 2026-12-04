# Matriz de compatibilidade

Parte de [docs/operacao](README.md). **Requisito não é compatibilidade validada** (DEC-016): o produto deve cobrir todos os fabricantes atuais de ativos de rede e fabricantes futuros, mas este documento só afirma o que há de evidência, no nível dela. Nada aqui diz "compatível" ou "suportado": o roadmap (`docs/superpowers/plans/2026-10-22-roadmap-produto-completo.md`, seção de níveis de evidência) proíbe, até existir E5, qualquer rótulo acima de "validado em simulador" (DEC-113).

## Níveis de evidência

| Nível | Significado | Pode aparecer como |
|---|---|---|
| E0 | planejado/documentado | "requisito, sem implementação validada" |
| E1 | implementado e compila (clippy, fmt, typecheck, build) | idem |
| E2 | provado por teste automatizado, inclusive banco com `TARANTULA_TEST_REQUIRE_DB=1`, dono NOSUPERUSER e mutações provadas | "provado por teste" |
| E3 | provado contra simulador de laboratório (persona identificada, digest da imagem, hash da fixture) | **"validado em simulador"** |
| E4 | homologado numa combinação real da matriz DEC-040 (VM ou host dedicado) | "homologado na combinação X" |
| E5 | validado em equipamento físico real (fora do escopo autorizado) | **nunca declarado** |

## Plataformas do produto (DEC-018, DEC-039, DEC-040, DEC-133)

As máquinas da matriz **ainda não estão disponíveis** (P-70, DEC-133): empacotamento e testes seguem em Podman e no Windows 11 do desenvolvedor, e a homologação por combinação fica **BLOCKED/NOT_RUN, nunca presumida**. Não existe nenhuma linha E4 nesta tabela, por isso.

| Plataforma | Componente | O que foi PROVADO | Nível | O que NÃO foi provado |
|---|---|---|---|---|
| Ubuntu Server 24.04 | SERVER `.deb` | Instalação por `apt` com dependências, usuário e modos, ciclo de vida (remove/upgrade/purge), `systemd-analyze verify`, **systemd real como PID 1 em contêiner Podman** (sobe sandboxado, `/healthz/ready` 200, reinício após `kill -9`), `migrate` pelo comando do README.Debian. Em **contêiner** Ubuntu 24.04.5. | E2 | Ubuntu Server **nativo**, reinício do host, ensaio de 30 dias, upgrade com migração nova, instalação por repositório APT [fonte: docs/arquitetura/ond07/07-T2-deb.md "Reinício do host, ensaio de 30 dias, nativo fora de contêiner"] |
| Ubuntu Server 26.04 | SERVER `.deb` | Idem, em contêiner Ubuntu 26.04 (systemd 259). | E2 | Idem. |
| Ubuntu Server 24.04 e 26.04 | AGENT `.deb` | Instalação, usuário `tarantula-agent`, modelo de configuração inválido de propósito recusado (saída 3), ciclo de vida. O religamento do AGENT no upgrade foi provado com um `systemctl` de mentira, **não** sob systemd real. | E2 | `init` e `enroll` pelo `systemd-run` (descritos, não exercitados), coleta real, ICMP sem privilégio. |
| Ubuntu Server 26.04 | WEB `.deb` | PHP 8.5.4, nginx e php-fpm do Ubuntu, pool PHP-FPM próprio sob systemd real, `/up` 200, cabeçalhos de segurança, `remove`/`purge`. | E2 | WEB de ponta a ponta contra um SERVER real dentro do pacote. |
| Ubuntu Server 24.04 | WEB `.deb` | **Não instala**: o Ubuntu 24.04 traz PHP 8.3 e a WEB exige PHP >= 8.4.1. DEC-134 (e): no 24.04 a WEB sai por imagem OCI. O teste prova a recusa do `apt`. | — | — |
| Linux com Podman/OCI | SERVER e WEB (imagens) | Imagens construídas e verificadas (SERVER não-root, FS somente leitura, `migrate`, `ready` com PostgreSQL e NATS reais; WEB sobe sem `APP_KEY` = recusa). Podman 6.1 sobre WSL. | E2 | `compose.yaml` **não foi executado** (só conferência estática; a topologia foi exercitada como pod), varredura de CVE, reprodutibilidade do build, canal de AGENTs em contêiner. |
| Linux com Podman/OCI (rede interna) | SERVER + AGENT + PostgreSQL + NATS + personas, ponta a ponta | Binários Linux de laboratório (não os pacotes) com SERVER real, AGENT real (inscrição e mTLS gerenciado reais, hora por NTS de laboratório) e personas do laboratório de simuladores: coleta por job, escrita com grant, TOTP e autorização assinada (e a rejeição por falta de grant, grant vencido, outra organização e autorização vencida), terminal somente leitura pelo WebSocket, AGENT parado e SERVER fora do ar, backup, restauração, cerca e `reconcile` com o AGENT reconectando. Detalhes e achados em `docs/desenvolvimento/homologacao/e2e-linux-lab-13-11-2026.md`. | E3 | **Terminal com hora NTS exata: recusado (`time_unproven`); só abriu com o relógio NTS adiantado** (achado 6.1). Sem E4: nenhuma máquina da matriz, sem systemd, sem proxy TLS nem WEB, bootstrap por auxiliar de laboratório. |
| Windows Server 2025 (Core e Desktop Experience) | SERVER, AGENT | **Nada homologado.** Não há instalador (o `.msi` aguarda a decisão sobre o EULA do WiX, DEC-133) nem serviço do Windows (SCM). | E1 | Tudo: instalação, serviço, ACL do diretório de dados, reinício, upgrade. |
| Windows 11 Pro 25H2/26H2 | AGENT | As suítes de teste Rust rodaram no Windows 11 Pro 26H2 do desenvolvedor (o AGENT em primeiro plano, `run`, com segredo mestre por DPAPI). Isso **não** é homologação da matriz. | E2 | Serviço do Windows, ACL do diretório de estado, instalador, reinício. |
| macOS, ARM64 | — | Fora da matriz inicial (macOS é futuro; ARM64 não foi incluído). | E0 | — |

Todas as demais afirmações sobre empacotamento (números de verificações, tamanhos, mutações) estão em `docs/arquitetura/ond07/07-T2-deb.md` e `07-T4-oci.md`; não as repita sem a fonte.

## Fabricantes, modelos e protocolos (gerado)

Lido da evidência mais recente do laboratório e do catálogo de modelos. Um modelo descreve **como** coletar; os modelos nascem `in_development` e o próprio documento do modelo não pode declarar `validated_*` (veja [autoria-de-modelos.md](autoria-de-modelos.md#maturidade-e-evidência)). A evidência E3 abaixo é contra **personas sintéticas** cujas fixtures **não foram conferidas** contra a documentação oficial dos fabricantes (`docs/arquitetura/ond03/03-T19-catalogo-evidencia.md`).

<!-- gerado:compatibilidade:inicio -->
Fonte: `docs/desenvolvimento/lab-sim/evidence/20261204T135154Z-catalogo.json` (execução de 20261204T135154Z; imagem do laboratório `02c70a20f706`; Podman 6.1.0) e `Tarantula-SERVER/models/catalog.sha256`. 34 linhas.

| Fabricante (do modelo) | Modelo | Protocolo | Nível de evidência | Fluxos exercitados/declarados | Persona simulada | Ressalvas |
|---|---|---|---|---|---|---|
| Hewlett Packard Enterprise Aruba | `aruba.aoscx` | snmp v2c | E3 (validado em simulador) | 3/4 | `snmp-aruba-v2c` | Net-SNMP do laboratório, não o motor do AGENT; fluxo não exercitado (a persona não o serve): snmp_interface_names |
| Hewlett Packard Enterprise Aruba | `aruba.aoscx` | snmp v3 | E3 (validado em simulador) | 3/4 | `snmp-aruba-v3` | Net-SNMP do laboratório, não o motor do AGENT; fluxo não exercitado (a persona não o serve): snmp_interface_names |
| Hewlett Packard Enterprise Aruba | `aruba.aoscx` | ssh | E3 (validado em simulador) | 4/4 | `ssh-aruba-aoscx` | — |
| Hewlett Packard Enterprise Aruba | `aruba.os-switch` | snmp v2c | E2 (só o modelo; protocolo não exercitado) | 0/4 | — | sem persona de laboratório |
| Hewlett Packard Enterprise Aruba | `aruba.os-switch` | snmp v3 | E2 (só o modelo; protocolo não exercitado) | 0/4 | — | sem persona de laboratório |
| Hewlett Packard Enterprise Aruba | `aruba.os-switch` | ssh | E3 (validado em simulador) | 2/4 | `ssh-aruba-os-switch` | fluxo não exercitado (a persona não o serve): interfaces, neighbors |
| Hewlett Packard Enterprise Aruba | `aruba.os-switch.telnet` | snmp v2c | E2 (só o modelo; protocolo não exercitado) | 0/4 | — | sem persona de laboratório |
| Hewlett Packard Enterprise Aruba | `aruba.os-switch.telnet` | snmp v3 | E2 (só o modelo; protocolo não exercitado) | 0/4 | — | sem persona de laboratório |
| Hewlett Packard Enterprise Aruba | `aruba.os-switch.telnet` | telnet | E3 (validado em simulador) | 2/4 | `telnet-aruba-os-switch` | fluxo não exercitado (a persona não o serve): interfaces, neighbors |
| Cisco | `cisco.ios` | snmp v2c | E3 (validado em simulador) | 3/4 | `snmp-v2c` | Net-SNMP do laboratório, não o motor do AGENT; fluxo não exercitado (a persona não o serve): snmp_interface_names |
| Cisco | `cisco.ios` | snmp v3 | E3 (validado em simulador) | 3/4 | `snmp-v3` | Net-SNMP do laboratório, não o motor do AGENT; fluxo não exercitado (a persona não o serve): snmp_interface_names |
| Cisco | `cisco.ios` | ssh | E3 (validado em simulador) | 3/4 | `ssh-cisco-ios` | fluxo não exercitado (a persona não o serve): neighbors |
| Cisco | `cisco.ios.telnet` | snmp v2c | E3 (validado em simulador) | 3/4 | `snmp-v2c` | Net-SNMP do laboratório, não o motor do AGENT; fluxo não exercitado (a persona não o serve): snmp_interface_names |
| Cisco | `cisco.ios.telnet` | snmp v3 | E3 (validado em simulador) | 3/4 | `snmp-v3` | Net-SNMP do laboratório, não o motor do AGENT; fluxo não exercitado (a persona não o serve): snmp_interface_names |
| Cisco | `cisco.ios.telnet` | telnet | E3 (validado em simulador) | 3/4 | `telnet-cisco-ios` | fluxo não exercitado (a persona não o serve): neighbors |
| Fortinet | `fortinet.fortios` | rest | E3 (validado em simulador) | 1/2 | `rest-fortios` | fluxo não exercitado (a persona não o serve): rest_interfaces |
| Fortinet | `fortinet.fortios` | snmp v2c | E2 (só o modelo; protocolo não exercitado) | 0/4 | — | sem persona de laboratório |
| Fortinet | `fortinet.fortios` | snmp v3 | E2 (só o modelo; protocolo não exercitado) | 0/4 | — | sem persona de laboratório |
| Fortinet | `fortinet.fortios` | ssh | E3 (validado em simulador) | 2/3 | `ssh-fortios` | fluxo não exercitado (a persona não o serve): interfaces |
| Huawei | `huawei.vrp` | snmp v2c | E3 (validado em simulador) | 3/4 | `snmp-huawei-v2c` | Net-SNMP do laboratório, não o motor do AGENT; fluxo não exercitado (a persona não o serve): snmp_interface_names |
| Huawei | `huawei.vrp` | snmp v3 | E3 (validado em simulador) | 3/4 | `snmp-huawei-v3` | Net-SNMP do laboratório, não o motor do AGENT; fluxo não exercitado (a persona não o serve): snmp_interface_names |
| Huawei | `huawei.vrp` | ssh | E3 (validado em simulador) | 3/4 | `ssh-huawei-vrp` | fluxo não exercitado (a persona não o serve): neighbors |
| Huawei | `huawei.vrp.telnet` | snmp v2c | E3 (validado em simulador) | 1/4 | `snmp-huawei-v2c` | Net-SNMP do laboratório, não o motor do AGENT; fluxo não exercitado (a persona não o serve): snmp_interface_names, snmp_interfaces, snmp_neighbors |
| Huawei | `huawei.vrp.telnet` | snmp v3 | E3 (validado em simulador) | 1/4 | `snmp-huawei-v3` | Net-SNMP do laboratório, não o motor do AGENT; fluxo não exercitado (a persona não o serve): snmp_interface_names, snmp_interfaces, snmp_neighbors |
| Huawei | `huawei.vrp.telnet` | telnet | E3 (validado em simulador) | 3/4 | `telnet-huawei-vrp` | fluxo não exercitado (a persona não o serve): neighbors |
| Juniper Networks | `juniper.junos` | snmp v2c | E2 (só o modelo; protocolo não exercitado) | 0/4 | — | sem persona de laboratório |
| Juniper Networks | `juniper.junos` | snmp v3 | E2 (só o modelo; protocolo não exercitado) | 0/4 | — | sem persona de laboratório |
| Juniper Networks | `juniper.junos` | ssh | E3 (validado em simulador) | 2/5 | `ssh-junos` | fluxo não exercitado (a persona não o serve): chassis, interfaces, neighbors |
| MikroTik | `mikrotik.routeros` | rest | E2 (só o modelo; protocolo não exercitado) | 0/4 | — | sem persona de laboratório |
| MikroTik | `mikrotik.routeros` | snmp v2c | E2 (só o modelo; protocolo não exercitado) | 0/4 | — | sem persona de laboratório |
| MikroTik | `mikrotik.routeros` | snmp v3 | E2 (só o modelo; protocolo não exercitado) | 0/4 | — | sem persona de laboratório |
| MikroTik | `mikrotik.routeros` | ssh | E3 (validado em simulador) | 2/4 | `ssh-mikrotik` | fluxo não exercitado (a persona não o serve): interfaces, neighbors |
| Generico | `snmp.generic` | snmp v2c | E3 (validado em simulador) | 3/4 | `snmp-v2c` | Net-SNMP do laboratório, não o motor do AGENT; fluxo não exercitado (a persona não o serve): snmp_interface_names |
| Generico | `snmp.generic` | snmp v3 | E3 (validado em simulador) | 3/4 | `snmp-v3` | Net-SNMP do laboratório, não o motor do AGENT; fluxo não exercitado (a persona não o serve): snmp_interface_names |
<!-- gerado:compatibilidade:fim -->

**A evidência é de 13/11/2026** (o rótulo do arquivo está na linha de fonte acima; o runner foi refeito nesse dia, 59 execuções aprovadas, 0 falhas, e a matriz não mudou em relação a 27/10/2026, ver [laboratorio-13-11-2026.md](../desenvolvimento/homologacao/laboratorio-13-11-2026.md)): o motor do AGENT e as personas podem ter mudado desde então, e a matriz só a compara com o **hash do modelo** (o gerador acusa uma evidência de outra versão do modelo). Refaça o runner antes de citar uma linha como atual. Como ler: **Fluxos exercitados/declarados** conta os fluxos do modelo (por exemplo `running_config`, `version`, `interfaces`, `neighbors`) que a persona serviu, contra os declarados. Fluxo não exercitado é comando que a persona não implementa: o comando vem do conhecimento público do fabricante e **não foi verificado**. Desde a trilha FIX7 o harness não tem mais casca de paginação: as personas paginam como um terminal (marcador em andamento e uma tecla) e as execuções que paginaram passam pelo motor do AGENT sem adaptação alguma (continua sendo "validado em simulador", nunca equipamento). SNMP nunca passa pelo motor do AGENT hoje: o transporte existe, mas não está ligado ao motor, e o laboratório o exercita com o cliente Net-SNMP.

## O que a matriz não diz

- **Qualquer fabricante ou modelo fora da tabela é E0**: requisito sem modelo no catálogo. Isso inclui a imensa maioria dos fabricantes atuais; o catálogo inicial tem poucas famílias e a abrangência universal é uma meta, não um fato.
- **Telnet** é opcional, vem desligado e só é habilitado por organização e por ativo (DEC-038); a linha Telnet acima é evidência do **modelo** contra uma persona, não autorização.
- **Escrita em equipamento** (restauração, correção): só `cisco.ios` e `cisco.ios.telnet` declaram a ação `set_vlan` (04/12/2026, E3: o AGENT aplicou e leu de volta contra a persona de escrita `cisco-ios-write`, rótulo `lab`, estilo IOS; **não** é Cisco IOS real, nenhum equipamento e nenhuma linha da tabela passou a "validado em equipamento"); os demais modelos do catálogo só leem. Uma ação só é gravável se o modelo declara `error_patterns` e `prompt`; sem eles o SERVER bloqueia a prévia e o AGENT recusa. Em 13/11/2026 (LAB2) o AGENT executou uma mudança de escrita, em **E3 contra uma persona de escrita de laboratório** (rótulo `lab`, modelo `lab.write-ios.*` fora do catálogo, VLANs em memória): aplicar com base comparada e leitura de volta independente, rejeição pelo equipamento, base mudada, autorização vencida ou de outra chave, queda no meio (`uncertain`) e chave de host trocada (SSH); ver [laboratorio-2-13-11-2026](../desenvolvimento/homologacao/laboratorio-2-13-11-2026.md). Isso **não** é compatibilidade de nenhum fabricante, não abre escrita em nenhuma linha da tabela e não passou por SERVER real (nem grant, nem auditoria, nem entrega por mTLS).
- **Nenhum equipamento físico** foi usado: E5 está fora do escopo autorizado e nunca é declarado.
- O terminal remoto do produto (somente leitura na v1, DEC-137) tem o WebSocket compilado e provado no arame e no navegador, mas **nunca de ponta a ponta com SERVER, AGENT e navegador reais**. Em 13/11/2026 o terminal do AGENT abriu, em E3, um PTY num `sshd` de persona e retransmitiu um comando de leitura (persona de laboratório com `PermitTTY yes`, não é equipamento); o SERVER real, o AGENT de produção (que recusa loopback) e o navegador não participaram: veja [operacao.md](operacao.md#terminal-remoto) e [laboratorio-13-11-2026.md](../desenvolvimento/homologacao/laboratorio-13-11-2026.md).
