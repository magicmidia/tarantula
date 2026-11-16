# Segurança e limites

Parte de [docs/operacao](README.md). Resumo para quem opera. **Nada aqui é homologação**: as provas foram em banco descartável, contêiner e simulador, não em máquina da matriz (P-70) nem em equipamento real. A fonte das afirmações está nos contratos citados; onde não há prova, está escrito.

## Modelo de ameaças (resumo)

| Ameaça | Controle | Prova e limite |
|---|---|---|
| Uma organização enxerga ou altera dado de outra | PostgreSQL compartilhado com **RLS `FORCE`**, contexto de usuário, de administrador global e **de organização por transação**, runtime sem privilégio de bypass; a consulta repete o filtro de organização (duas camadas); autorização final no SERVER, nunca no PHP | Varredura IDOR gerada do OpenAPI: nenhuma rota de organização deu acesso, diferença de status, corpo, cabeçalho ou tempo grosseiro entre organização alheia e inexistente [fonte: docs/desenvolvimento/homologacao/seguranca-global.md "232 operações, 4 chamadores"]. Duas das mutações sobreviveram porque a RLS cobre sozinha (camada redundante deliberada). Limite: 32 identificadores de recurso usam só id aleatório na varredura; cada um é coberto pela suíte do seu domínio. |
| Login por força bruta, enumeração de usuário | Resposta única `401` para usuário inexistente, senha errada, conta inativa e TOTP errado, com hash de preenchimento; contador de falhas também para usuário inexistente; lista **assinada** de senhas bloqueadas; consulta k-anonymity remota opcional por organização (desligada por padrão) | `seguranca-global.md`, "Sem achado". A WEB limita só `POST /login`; `POST /account/password` e `/account/totp` não têm limite de taxa na WEB (achado F7, informativo). |
| Roubo de sessão | Token opaco, 15 min de inatividade e 8 h absolutas, sessões revogáveis individualmente; trocar senha ou TOTP revoga todas | `Tarantula-SERVER/README.md`; DEC-061. |
| Operação indevida em equipamento | Coleta, descoberta, terminal e mudança exigem **grant explícito com escopo e validade para todos os papéis** (DEC-126 #4); escrita offline bloqueada por padrão e só com autorização assinada pelo SERVER (DEC-020, DEC-035); correção manual exige confirmação com TOTP | `docs/desenvolvimento/LICOES-REVISAO.md`; limite: uma autorização assinada que o AGENT já recebeu vale **no AGENT** até o prazo dela, mesmo isolado (07-T5). |
| AGENT falso ou chave de AGENT vazada | mTLS com identidade por AGENT; inscrição por token de uso único (só o hash no banco), âncora exclusiva `server.root_certificate` sem queda para as raízes do SO; folha só com chave nova na renovação; folha antiga `superseded` e auditoria de suspeita de clonagem | `docs/arquitetura/PKI-AGENT.md` §4 a §6. **Limite assumido e escrito: o comprometimento do SERVER é o comprometimento da autoridade de AGENT.** A raiz offline e a intermediária restrita limitam a persistência, não a evitam. |
| Relógio errado ou adulterado no AGENT | Hora confiável só nasce de amostra autenticada (NTS); sem ela, operações dependentes de tempo ficam suspensas e nenhum prazo é renovado; âncora que impede o tempo de voltar (DEC-036) | `docs/desenvolvimento/agent-tempo.md`. Limite: restaurar o `state_dir` inteiro para uma cópia antiga e consistente **não é detectado localmente**. |
| Segredo vazando (log, argumento, URL, banco, backup) | Segredos só por arquivo, `Zeroizing`, tipos opacos; credencial de equipamento **somente-escrita** pela API; o pacote de backup não carrega nenhuma chave da instalação; o log de acesso da WEB não grava a query string da busca | Varredura de vazamento ponta a ponta com controle positivo nas suítes; `tools/secret_scan.py` com autoteste. Limite: a redação de segredos de modelo é melhor esforço. |
| Entrada hostil (parsers) | Fuzz determinístico de Telnet, protobuf da sessão, pacotes assinados, modelo JSON e BER; assinatura válida sobre lixo não protege o decodificador e é testada | `Tarantula-AGENT/tests/fuzz_inputs.rs`; sem pânico, laço ou amplificação nos alvos. Não cobre o importador de CSV (só alcançável por HTTP com banco). |
| Conteúdo de equipamento, modelo ou log tratado como instrução | Tudo que vem do equipamento é **dado**: forma, tamanho e vocabulário validados; modelo não executa código (DEC-017) | `LICOES-REVISAO.md` item 13. |
| Terminal remoto abusado | Autorização recalculada a cada poucos segundos, ticket de uso único, sem retomada, gravação da **saída** cifrada opcional, token de serviço nunca abre terminal | `docs/arquitetura/ond05/05-T7-terminal-server.md`. O WebSocket está compilado e provado no arame e no navegador, **não** de ponta a ponta com as peças reais (veja [operacao.md](operacao.md#terminal-remoto)); o limite por endereço de origem não é aplicado (atrás de proxy valeria para a instalação inteira). |
| Restauração de backup reabre acesso | Banco restaurado nasce **retido** (`held`): sem canal de AGENT, sem broker, sem trabalhadores; o `hold` revoga sessões, tokens de conta de serviço, autorizações de escrita offline e concessões `change.apply` e `terminal.open`; liberar é ato do administrador global no console, com TOTP, e exige reiniciar | [backup-restauracao.md](backup-restauracao.md). Limites: usuário suspenso depois do backup volta ativo, senha e TOTP trocados voltam os antigos, certificados de AGENT revogados voltam (checklist do operador). |

## Isolamento entre organizações

- **Banco**: RLS forçada também para o dono do schema; o runtime não tem `UPDATE`/`DELETE` em trilha imutável (auditoria, modelos, evidências); rotinas `SECURITY DEFINER` com `search_path` fixo e `REVOKE ... FROM PUBLIC`.
- **Contexto**: cada transação declara usuário, administrador global e organização; sem contexto, a RLS não devolve linha.
- **Quatro papéis fixos**: Administrador global, Administrador da organização, Operador e Leitor, sem papéis customizados na v1. A matriz de autorização é testada por papel e por condição (`Tarantula-SERVER/tests/authorization_matrix.rs`).
- **Suspensão**: suspender a organização bloqueia sessões e operações **só nela**, preserva o acesso válido a outras organizações e **não cancela trabalho já aceito** com recibo durável (valem autorização e validade originais, DEC-071). Suspender o usuário revoga todas as sessões; revogar o vínculo remove acesso só àquela organização.
- **AGENT compartilhado**: SQLite, diretórios de artefatos e chaves separados por organização (DEC-030). **Isolamento lógico não protege contra o comprometimento integral do processo compartilhado.**
- **Conta de serviço** (token): nunca tem mais poder que o administrador que a criou (papel da conta, escopos, papel e grants atuais do dono); validade padrão e máxima são valores provisórios (DEC-131); fechada a toda operação fora de `/organizations/{organizationId}` e à própria administração de contas e tokens.

## O que há em `homologacao/seguranca-global.md`

A revisão de segurança global (07-T11), parte automatizável, de 13/11/2026: achados F1 a F8 por gravidade, saídas literais de `cargo audit`, `cargo deny`, `composer audit`, `npm audit` e das varreduras, sete mutações (duas sobreviventes justificadas) e a lista do que **não** foi coberto. Leia o arquivo inteiro antes de uma decisão de risco: [seguranca-global.md](../desenvolvimento/homologacao/seguranca-global.md). Resumo honesto dos achados:

| # | Gravidade | Estado |
|---|---|---|
| F1 | baixa | corpo inválido responde `400` antes da autorização em 22 operações de organização [fonte: docs/desenvolvimento/homologacao/seguranca-global.md "22 operações de organização respondem"] (não é oráculo de existência: o `400` é o mesmo para organização alheia e inexistente); correção nos handlers é **decisão do Gerente, pendente** |
| F2 | média (a confirmar) | Symfony 8.1.9 no `composer.lock` com 6 avisos; atualizar dentro do patch é decisão do Gerente |
| F3 | média | `libsqlite3-sys` 0.37.0 (RUSTSEC-2026-0459) no SQLite embutido do AGENT; depende de nova versão do `sqlx` |
| F4 | baixa | `russh` 0.63.3 (RUSTSEC-2026-0495); o AGENT usa só o cliente SSH, provavelmente inaplicável |
| F5 | informativa | `pulldown-cmark` só no lockfile, fora do grafo resolvido; `rustix` "unsound" só para `xattr` com buffer zero; `rsa` 0.10.0-rc.18 (RUSTSEC-2023-0071) **aceito** desde a OND-06, sem correção no upstream |
| F6 | baixa | **HSTS depende de `TRUSTED_PROXIES`**: sem configurar o proxy TLS, não há HSTS. Configure (veja [instalacao.md](instalacao.md#proxy-tls-da-web)). |
| F7 | informativa | sem limite de taxa na WEB para troca de senha e de TOTP; `GET /instance` lido por qualquer sessão (confirmar a intenção) |
| F8 | informativa | três chaves SSH privadas **de teste** versionadas como fixtures, na allowlist exata do `secret_scan.py` |

Não executado: varredura dos artefatos construídos (pacotes e imagens) com `secret_scan.py scan --extra`, e execução do navegador contra os cabeçalhos.

## Dívidas conhecidas e aceitas (cada uma com a fonte)

- **Rede da composição OCI**: o SERVER só escuta em loopback e o NATS sem TLS só em loopback; por isso WEB e NATS **dividem o espaço de rede do SERVER** e alcançam o PostgreSQL na rede. O que protege o banco é a credencial (só o SERVER monta a URL do runtime), **não** isolamento de rede. Separar de verdade exige bind não-loopback no SERVER ou TLS no NATS (`docs/arquitetura/ond07/07-T4-oci.md`, dívida 1).
- **NATS como root dentro do contêiner** (imagem de terceiros, capacidades removidas, FS somente leitura), **imagens base por tag e não por digest** e `debian:bookworm-slim` rolante (07-T4).
- **Segredos só por variável de ambiente no produto**: o empacotamento contorna com `NOME_FILE` no entrypoint (07-T4, dívida 2).
- **Modo manutenção**: não bloqueia a ingestão gRPC dos AGENTs nem as sessões de AGENT já abertas; as leituras com efeito (renovação de sessão) passam por serem `GET`; o portão vive em memória por processo, com um processo por banco (07-T6).
- **Backup**: o pacote não é cifrado de novo (todo segredo dentro já está selado com chave que **não** está no pacote; o que mais importa nele, inventário, auditoria e e-mails, depende de **onde** o pacote fica); integridade por SHA-256 e `pin` do manifesto, sem assinatura; no Windows a ACL do pacote não é verificada; RPO igual à idade do backup (07-T5).
- **Observabilidade**: a WEB ainda não envia `X-Request-Id`, então o log do SERVER e o da WEB não se juntam; não há métricas por domínio (fila, AGENTs conectados, espaço); a ACL do arquivo do token do `/metrics` no Windows não é conferida (07-T7).
- **Carga**: a varredura sequencial de `agent_status_schedules` por sessão colapsa o SERVER na escala de milhares de AGENTs nesta máquina; **nada foi corrigido no produto** e o número é medição, não capacidade (DEC-015; `docs/desenvolvimento/homologacao/carga-2026-11-13.md`). Pool de 32 conexões, `acquire_timeout` de 3 s e o limite de inscrição são constantes em código, sem variável de ambiente.
- **Sem assinatura de artefatos** nem repositório remoto de pacotes (DEC-133): os `.deb` e as imagens saem rotulados "sem assinatura, não destinado à distribuição". Digests e licença continuam com o responsável.
- **AGENT no Windows**: ACL do diretório de estado não é definida pelo produto (hoje não há instalador) e `--token-file` não confere a ACL: prefira `--token-stdin` e apague o arquivo.
- **Segundo fator opcional (DEC-139)**: o TOTP é obrigatório por padrão e DESLIGÁVEL por conta (Perfil da WEB, `tarantula account mfa disable` ou o console `tarantula-server user set-mfa`). Com ele desligado a senha sozinha abre a sessão e prova a pessoa nas confirmações sensíveis (login, troca de senha, mudanças, ajustes de escrita offline, automação e terminal); a liberação da cerca de restauração, a emissão do material de recuperação, a recuperação de conta por outro administrador e as contas de serviço seguem exigindo o fator LIGADO (`403 mfa_required`). Não existe política por organização ou instalação que PROÍBA desligá-lo (dívida): quem pode entrar com a senha pode desligar o próprio fator com a senha e um código. As telas da WEB e da CLI de confirmação sensível ainda pedem só o código (a senha atual para conta sem fator é aceita pelo SERVER, `current_password`, mas ainda não há campo na tela).
- **Recuperação de conta**: o contador de tentativas do material de recuperação protege contra chamador honesto, não contra quem detém a credencial `tarantula_recovery`; guarde-a como segredo de console. `rotate-recovery-material` não bloqueia tentativas de senha/TOTP além do acesso ao console (`Tarantula-SERVER/README.md`).
- **Sem alta disponibilidade do SERVER**: o desenho atual assume **um processo por banco** (estado do relé do terminal e do portão de manutenção em memória).

## O que o produto NÃO faz

- **Não altera ativo real sem laboratório ou escopo autorizado.** Nenhum teste, nenhuma prova e nenhum exemplo desta documentação tocou equipamento real; o produto só altera um equipamento por mudança com grant, escopo, validade e confirmação (DEC-019, DEC-126 #4).
- **Não declara compatibilidade com fabricante** além do nível de evidência de [compatibilidade.md](compatibilidade.md); simulador não certifica suporte físico.
- **Não afirma capacidade** (DEC-015): milhares de ativos fazem parte do sistema, mas não há estimativa inicial nem medida válida de dimensionamento.
- **Não executa script geral, plugin nativo dinâmico nem coletor Python** (DEC-012, DEC-017).
- **Não oferece terminal por token de serviço** nem terminal sem grant; o terminal da v1 é **somente leitura**, online, sem fila e sem retomada.
- **Não restaura sozinho** o estado de acesso: o banco restaurado fica retido até um administrador global liberar.
- **Não roda a WEB em Windows** (fora da matriz, DEC-133), nem em ARM64 ou macOS.
- **Não usa rede externa por conta própria**: a consulta de senha comprometida é opcional por organização e desligada por padrão (exige IP público em https na porta 443); o relé SMTP, o S3 e a exportação Git são opcionais e a Git só alcança os destinos da lista `TARANTULA_GIT_EXPORT_ALLOWED_HOSTS`.
