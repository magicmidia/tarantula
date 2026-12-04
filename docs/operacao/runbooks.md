# Runbooks

Parte de [docs/operacao](README.md). Cada runbook tem **sintoma, verificação, ação, risco e o que NÃO fazer**. Eles descrevem o comportamento **provado em teste e em contêiner**; onde um cenário nunca foi exercitado (perda de energia real, ensaio de 30 dias, máquina nativa) está dito. Em dúvida: pare, preserve o estado (spool do AGENT, banco, chaves) e não improvise sobre dado. Comandos citados: [api.md](api.md), [operacao.md](operacao.md), [backup-restauracao.md](backup-restauracao.md).

Regra geral: **nunca apague o spool do AGENT (`state_dir`), o diretório de artefatos nem as chaves da instalação para "limpar" um problema**. O spool guarda resultados ainda não sincronizados (DEC-025) e as chaves não se recuperam.

## Recuperação de conta

**Sintoma:** um administrador perdeu o TOTP (ou o celular), ou ninguém consegue entrar como Administrador global. A recuperação é **assistida por administrador autorizado e feita no console do SERVER**; ela revoga as sessões existentes e exige **novo provisionamento de TOTP** antes de liberar a conta (DEC-062).

**Caminho A: existe outro Administrador global ativo.**

1. O outro administrador **suspende** a conta-alvo (`tarantula users update --set status=suspended --if-match <revisão>`, ou pela WEB).
2. No host do SERVER, com terminal interativo: `tarantula-server recover-account`. Siga os prompts (a senha e os códigos são digitados; o novo segredo TOTP aparece **uma vez**). A conta é reativada e **todas as sessões anteriores são revogadas** só depois de validar o novo TOTP e confirmar a operação no banco. Ela **não altera a senha**.
3. Tentativas negadas (credenciais, TOTP, conta-alvo inexistente ou **não suspensa**) geram o evento `account.recovery_denied` em transação própria, só com código de motivo.

**Caminho B: não existe outro Administrador global ativo.** `recover-account` falha fechado; use o **material de recuperação** (`TARREC-...`), gerado no `bootstrap` ou por `rotate-recovery-material`:

```bash
tarantula-server recover-with-material
```

Pede o material (prompt mascarado; formato e dígito verificador validados localmente), o login-alvo, mostra um novo segredo TOTP **uma vez** e exige o código, aceita uma nova senha (opcional; política e lista assinada) e **gera um novo material** (mostrado uma vez, tela limpa, redigitação inteira). Sucesso: conta reativada, TOTP (e senha) trocados, **todas as sessões revogadas**, o material novo vale e o antigo está consumido. Se o material é recusado: "o material digitado não foi aceito (n/5 tentativas)"; **5 tentativas erradas bloqueiam** (cerca de 15 minutos; `material_locked` informa o tempo restante). Se existe outro administrador ativo, o console nega e indica `recover-account`.

**Verificação:** entre com a conta (WEB ou `tarantula login`); `GET /api/v1/recovery-material` (estado, sem o segredo) diz se há material ativo. **Risco:** quem tem o material e acesso ao console vira Administrador global: custódia **fora do SERVER**. **Resultado incerto** (a conexão caiu depois do envio): o console faz uma única pergunta ao banco; se não confirmar, **não afirma** qual material vale e manda entrar como administrador e **girar o material** (`tarantula-server rotate-recovery-material`, que exige login, senha e TOTP de um administrador global ativo).

**NÃO faça:** apagar a conta e recriar (perde vínculos e histórico); editar o banco à mão para "destravar" um bloqueio de tentativas sem o procedimento (se o relógio recuou e o bloqueio dura mais, só o **dono do schema** o libera com uma instrução registrada no procedimento de mudança: `Tarantula-SERVER/README.md`); deixar o PostgreSQL registrar parâmetros de SQL do login do console (vaza o candidato negado); rodar o console com `TARANTULA_TOTP_KEY` diferente da do SERVER (o TOTP gravado fica indecifrável e a conta não entra). Limites declarados: os fluxos de console foram provados com terminal roteirizado, **sem PTY real**; a limpeza de tela não foi verificada em conhost/Windows Terminal/ConPTY.

## Segundo fator (TOTP) desligado ou perdido

**Sintoma:** uma conta (em geral a de teste local) não deve pedir o código TOTP, ou o autenticador foi perdido. O segundo fator é **opcional por conta** (DEC-139) e vem **ligado** por padrão.

**Pela pessoa dona da conta (sessão aberta):** WEB, *Configurações > Segurança > Segundo fator* (ou `tarantula account mfa disable`). Exige a **senha atual** e um **código novo** do autenticador; encerra as **outras** sessões da conta (esta fica) e grava o evento de auditoria `mfa.disabled` com a pessoa. Para ligar de novo: *Validar e ligar o segundo fator* (ou `tarantula account mfa enable`): um **segredo novo** é mostrado **uma vez** e provado com um código; o segredo antigo é substituído.

**Pelo console do SERVER (sem o código; conta de teste ou autenticador perdido):** no host, com terminal interativo e `TARANTULA_RECOVERY_DATABASE_URL`:

```bash
tarantula-server user set-mfa --login conta-de-teste --off
tarantula-server user set-mfa --login conta-de-teste --on
```

O console pede o login e a **senha** de um **administrador global** (o código TOTP não é pedido: é o que o comando contorna), mostra o efeito e pede a palavra `DESLIGAR` ou `LIGAR` digitada. O banco confere de novo o ator, muda a chave, **encerra todas as sessões da conta** e audita (`mfa.disabled`/`mfa.enabled`, `via: console`). Senha errada, ou conta que não é administradora global ativa, não muda nada e é auditada (`account.recovery_denied`, motivo `mfa_console_invalid_credentials`). **Ligar pelo console reativa o MESMO autenticador de antes** (o segredo antigo fica guardado, sem uso, enquanto o fator está desligado): se ele foi removido do aplicativo, ligue pela WEB, que troca o segredo.

**Com o fator desligado:** o login pede só a senha (um código enviado é ignorado e nada é gasto); a troca de senha e as confirmações sensíveis aceitam a **senha atual** em `current_password` (a WEB e a CLI perguntam a senha, no lugar do código, nas telas e comandos de confirmar/resolver mudança, ajuste da confirmação por TOTP, automação e terminal); uma conta que mandou só o código recebe `400` claro sem contar tentativa, e a senha errada conta para a trava do login. **Continuam exigindo o fator LIGADO** (`403 mfa_required`): a liberação da cerca de restauração (`tarantula-server backup reconcile`, `POST /restore-hold/release`), a emissão do material de recuperação (`rotate-recovery-material`), o administrador que prova outra recuperação por `recover-account` e a emissão/adoção de tokens de conta de serviço. Religue o fator antes dessas operações.

**Recuperação de conta (`recover-account` e `recover-with-material`):** a conta recuperada volta com o fator **LIGADO**, com o autenticador NOVO que a recuperação provisiona (o que neutraliza uma senha roubada, DEC-062); a auditoria (`user.recovered`, `account.recovered_with_material`) registra o estado de antes (`target_mfa_enabled_before`) e o de depois (`target_mfa_enabled`). Para desligar de novo, use o Perfil ou o console.

**Risco:** com o fator desligado, a senha é o único segredo da conta: use só em ambiente de teste/laboratório. **NÃO faça:** desligar o fator de uma conta de produção para "conveniência"; editar `users.mfa_enabled` à mão (o runtime não tem essa permissão e a rotina do console é quem encerra as sessões e audita). **Limite declarado:** não existe política por organização ou instalação que proíba desligar o fator; o fluxo do console foi provado com terminal roteirizado, **sem PTY real**.

## Perda de energia

**Estado: perda de energia real NUNCA foi exercitada** (`docs/desenvolvimento/homologacao/03-persistencia.md`: "Sem prova de perda de energia"). O que se sabe: `kill -9` do SERVER sob systemd é seguido de reinício automático (provado em contêiner), e o SERVER abatido a meio de 1 000 AGENTs voltou pronto em segundos com **0 evento perdido e 0 duplicado** [fonte: docs/desenvolvimento/homologacao/carga-2026-11-13.md "0 evento perdido, 0 duplicado"]; o spool do AGENT é SQLite `synchronous=FULL`.

**SERVER / PostgreSQL**
- *Sintoma:* host reiniciou. *Verificação:* `systemctl status tarantula-server`; `tarantula-server doctor`; `tarantula-server migrate status`; `/healthz/ready`. O SERVER **volta no estado do banco**, inclusive em manutenção se estava.
- *Ação:* deixe o serviço subir (`Restart=on-failure`); confirme `ready`. Jobs que estavam `running` com lease vencida viram `uncertain` no primeiro ciclo e **nunca** são redespachados sozinhos (DEC-128 #5); mudanças `started` com lease vencida viram `uncertain` e entram no fluxo de resolução (`tarantula changes resolve`, com confirmação). *Risco:* um job de leitura `uncertain` precisa de decisão do operador (`retry` ou `discard`): `tarantula-server collections resolve --organization ID --collection ID --job ID --decision retry|discard`.
- **NÃO faça:** restaurar backup "por garantia"; apagar `restore_hold` ou linhas de jobs; reiniciar o SERVER em laço se `StartLimitBurst` esgotou sem ler o motivo (`journalctl -u tarantula-server`).

**AGENT**
- *Sintoma:* host do AGENT reiniciou. O estado de tempo volta a **`Untrusted`** (nada lido do disco vira hora): as operações que dependem de tempo (escalonador de coleta e status, validade de autorizações) ficam **suspensas até a primeira amostra NTS autenticada**; resultados e pendências não são tocados e **nenhum prazo é renovado** (DEC-036). *Verificação:* logs (`journalctl -u tarantula-agent`) e `tarantula-agent diag`. *Ação:* garanta o relógio do host e o alcance do servidor NTS; o AGENT retoma sozinho. Veja [relógio não confiável](#relógio-não-confiável).
- **NÃO faça:** apagar `identity/` ou `orgs/` do `state_dir`; restaurar o `state_dir` de uma cópia antiga (o retrocesso consistente de âncora e spools **não é detectado localmente**).

## Disco cheio no AGENT

**Sintoma:** log `storage_paused` (causa `low_space`, `measure_failed` ou `reserve_consumed`). **Comportamento (DEC-025):** abaixo do limiar de pausa (padrão: o maior entre 1 GiB e 10 % do volume [fonte: docs/desenvolvimento/agent-disco.md "maior entre 1 GiB e 10 %"]) o AGENT **não reserva novas ocorrências**; o que já foi reservado termina e seu resultado, recibos e diagnósticos continuam sendo gravados. **Nunca descarta pendência para abrir espaço.** Num ENOSPC físico ele libera uma **reserva de 64 MiB** [fonte: docs/desenvolvimento/agent-disco.md "arquivo de reserva (64 MiB"] (`storage-reserve.bin`), repete a escrita uma vez e passa a `reserve_consumed`; sem reserva a escrita falha com `StorageFull`, sem falso sucesso. Ao recuperar espaço a reserva é recriada **antes** de voltar a `Normal` (limiar de retomada padrão 15 %, histerese) e o episódio vira um evento de diagnóstico enviado ao SERVER.

**Verificação:** `tarantula-agent diag --config /etc/tarantula-agent/agent.toml --out /tmp/diag.json` (bytes totais e livres do volume, reserva presente, tamanho do spool); `df` no volume do `state_dir`.

**Ação:** libere espaço **fora** do spool (logs do host, pacotes, outros dados) ou aumente o volume. O AGENT retoma sozinho (o estado pode demorar até 10 s a acompanhar). Se o ENOSPC foi físico, confira a retomada nos logs `storage_resumed` e o evento do episódio. A retenção local só apaga eventos **já confirmados pelo SERVER**, depois do período local (padrão 7 dias) e **somente com tempo UTC comprovado**.

**Risco:** a coleta nova **para** enquanto o disco está cheio (agendas atrasadas coalescem em uma execução ao retomar). Um episódio em curso não é persistido entre reinícios: se o processo morre pausado, o diagnóstico daquele episódio se perde. Não há cota por organização (a política atua por volume). **Não provado:** volume pequeno real no Windows (só injeção do medidor), Windows Server, desempenho da purga com milhões de linhas.

**NÃO faça:** apagar arquivos do `state_dir` ou o spool SQLite; baixar os limiares `[storage]` para "caber"; achar que o AGENT descartará o antigo (não descarta).

## AGENT offline por até 30 dias

**Requisito (DEC-014):** o AGENT continua coletando status e novas coletas, **armazena** os resultados e sincroniza quando o SERVER volta; isso não é um buffer só de trabalhos já recebidos. **O que NÃO foi provado:** o **ensaio real de 30 dias** (07-T10) não foi executado; os testes de carga cobriram reenvio acumulado de 200 eventos por AGENT, e o resto é por testes de falha do AGENT.

**Sintoma:** o AGENT aparece parado em `tarantula status-agents list`; log `sync_unavailable` (uma vez por transição). **Verificação:** `tarantula agents get <ID>`, `tarantula-agent diag`, logs do AGENT e do SERVER.

**O que continua e o que para durante o isolamento:**

| Item | Comportamento |
|---|---|
| Coleta e status | continuam, **se houver tempo confiável** (NTS acessível); sem hora autenticada as operações dependentes de tempo ficam suspensas e os resultados preservados |
| Sincronização | o AGENT tenta sozinho; ao voltar, reenvia os mesmos bytes (idempotente) |
| **Escrita offline** | **bloqueada por padrão**; só com habilitação explícita por organização e **somente** ações já autorizadas pelo SERVER, com prazo explícito dentro do teto por tipo de ação (DEC-020, DEC-035; tetos provisórios: máximo da instalação 7 dias, padrões da organização restauração 4 h, manual 4 h, correção automática 24 h: DEC-130). **Os 30 dias de coleta não definem a validade da escrita.** Reinício e retransmissão **não** renovam a autorização |
| Credenciais | cofre local cifrado abastecido pelo SERVER, ou cofre externo acessível durante o isolamento, conforme a configuração da organização (DEC-021). **Não presuma cópia local sem autorização** |
| Autorização ou credencial vencida sem renovação possível | política por organização (DEC-026): padrão **suspende só as operações afetadas**; alternativa suspende **todas** as da organização. Resultados preservados e expiração sinalizada. **Nenhuma modalidade usa credencial ou autorização vencida** |
| Certificado do AGENT | folha de 180 dias renovada pela sessão (janela de 60 dias): um AGENT isolado até o vencimento precisa de **nova inscrição por novo grant**, que preserva o `instance_id` e o spool |

**Ação:** restaure a conectividade (rede, DNS, certificado do servidor, NTS); confira `sync_restored` nos logs. Se o certificado venceu, emita novo grant (`tarantula agents enrollment-grants issue`) e rode `enroll` com o serviço parado. Se o piso de versão (`min_agent_protocol_minor`) recusa o AGENT, **atualize o pacote do AGENT** (ele continua coletando enquanto isso).

**NÃO faça:** reinstalar o AGENT apagando o `state_dir`; mudar o `instance_id`; subir uma segunda cópia do AGENT com a mesma identidade (a nova sessão substitui a anterior, DEC-124); "adiantar" o relógio para forçar a retomada.

## Relógio não confiável

**Princípio (DEC-036):** hora confiável só nasce de uma amostra **autenticada** (NTS); não há queda para NTP simples nem para o relógio local. Após reinício, problema de relógio ou regressão, o AGENT suspende **somente** as operações cuja validade temporal não pode ser comprovada, preserva resultados, sinaliza o motivo e **não renova prazos**. Leitura em contingência de validade desconhecida **não** é permitida; expiração comprovada segue DEC-026.

| Estado | Significa | Quando acontece |
|---|---|---|
| `Untrusted` | nenhuma amostra aceita neste processo, ou a última tem mais de 30 s | partida, perda do servidor NTS |
| `Regressed(SampleBehindAnchor)` | amostra autenticada atrás da âncora | âncora adiantada demais (envenenada) ou relógio da fonte atrasado |
| `Regressed(SampleAheadOfAnchor)` | amostra que salta além do tempo decorrido mais a tolerância (padrão 300 s) | fonte NTS errada; **rejeitada sem gravar** |
| `Regressed(AnchorRollback)` | arquivo da âncora apagado ou mais antigo que a testemunha do spool | restauração parcial do `state_dir` |
| `Regressed(AnchorUnreadable)` | âncora adulterada, truncada ou de outra instância | arquivo ruim vai para `time-anchor.bin.corrupt` |
| `Regressed(WallClockBehind)` | o relógio local recuou mais de 60 s | ajuste de relógio, VM restaurada |

**Verificação:** logs `time_sample_rejected` e falhas de NTS; `tarantula-server doctor` mostra no SERVER a verificação `database.clock_skew` (relógio do SERVER contra o do banco). **Ação normal:** corrija o relógio do host e o alcance do servidor NTS; **a próxima amostra autenticada aceita volta a `Trusted` sozinha**. Requisito de partida: o relógio do host deve estar dentro da validade do certificado do servidor NTS, senão o NTS-KE não valida o certificado.

**Ação excepcional (âncora envenenada, o tempo real é recusado como `SampleBehindAnchor`):** é **local e auditável**:

```bash
systemctl stop tarantula-agent
tarantula-agent time reset-anchor --config /etc/tarantula-agent/agent.toml
systemctl start tarantula-agent
```

Exige o serviço **parado** (a trava de instância; com o serviço rodando o comando sai com 8), apaga `time-anchor.bin`, a quarentena e a testemunha de **todos** os spools, grava um evento de diagnóstico `time_anchor_reset` em cada organização e **nunca toca em pendências ou recibos**. Efeito colateral aceito: agendas que apenas rodaram recentemente executam uma vez a mais (coalescidas, DEC-085).

**NÃO faça:** `reset-anchor` por qualquer instabilidade (só quando o tempo real é recusado de forma persistente); apagar `time-anchor.bin` à mão; ajustar o relógio do host para a frente "para passar" a validade de uma credencial; restaurar o `state_dir` de uma cópia antiga. **Limites:** libfaketime, relógio do SO realmente regredido e reboot de VM/host **não** foram exercitados; o NTS foi provado contra um servidor sintético, sem servidor NTS real.

## Rotação de chaves e certificados (PKI)

| O que | Como | Estado |
|---|---|---|
| **Folha do AGENT** (180 dias por padrão) | **automática**: o AGENT envia `RenewalRequest` com chave nova pela sessão da folha mais recente quando restam no máximo 60 dias; a folha antiga vira `superseded` no primeiro uso da nova | provado em teste; nada a fazer. Apresentar uma folha `superseded` é recusado e audita `agent.clone_suspected` (suspeita de clonagem) |
| **Intermediária** (3 anos) | **começa com pelo menos 180 dias mais margem antes do vencimento**; `tarantula-server pki status --dir ...` alerta. `init-intermediate` (SERVER), `sign-intermediate` (máquina da raiz **offline**), `import-intermediate` (SERVER). As duas intermediárias são aceitas durante a transição | provado em teste (comandos em [instalacao.md](instalacao.md#pki-dos-agents)); **não** provado em máquina da matriz |
| **Raiz** (10 anos, offline) | trocar a raiz obriga **reinscrever todos os AGENTs**; rotação automática da raiz está **fora de escopo** | não há procedimento além de refazer o `init-root` |
| **Certificado TLS do servidor** (CA do operador) | rotina do operador; o AGENT ancora em `server.root_certificate` (e o `enroll` **só** nela) | se a **CA** mudar, entregue o novo `ca.pem` ao AGENT; **não confirmado** se o AGENT relê o arquivo sem reinício: reinicie o serviço |
| **Revogar um certificado** | `tarantula-server pki revoke <impressão digital>` (auditado, ator "console"); a sessão cai no próximo quadro. AGENT que perdeu a chave: novo grant (`enroll` de novo preserva `instance_id` e spool) | provado em teste |
| **Chaves de aplicação** `totp`, `credential`, `pki` | `tarantula-server keys rotate --key <totp\|credential\|pki>` com o SERVER **parado**; procedimento completo em [Girar uma chave de aplicação](#girar-uma-chave-de-aplicação) | provado em teste (banco descartável e arquivos reais); **não** provado em máquina da matriz |
| **Chaves de aplicação** `artifact` e `recording` (`TARANTULA_ARTIFACT_KEY`, `TARANTULA_RECORDING_KEY`) e `TARANTULA_PACKAGE_SIGNING_KEY` | **sem procedimento** (dívida): `keys rotate --key artifact\|recording` existe, mas **recusa** sem alterar nada, porque recifrar os arquivos selados e as gravações exige lotes retomáveis; a chave de assinatura de pacotes não está coberta. **Trocar o valor inutiliza o que ela selou** (artefatos, gravações). Não o faça sem um plano aprovado | **sem procedimento** |
| **Senhas dos papéis do PostgreSQL** | troque no banco e no arquivo `database_url` (ou `migration_database_url`) e reinicie o serviço | rotina do operador; sem prova específica |

**NÃO faça:** gerar chave nova por cima do arquivo da chave existente; copiar a chave da raiz para o SERVER; misturar os dois modos de PKI; esquecer que **comprometer o SERVER é comprometer a autoridade de AGENT** (a defesa é a raiz offline e a revogação por impressão digital). Depois de **restaurar um backup**, as revogações feitas depois dele voltam ao estado antigo: reaplique-as (`pki status --dir ... --export-revoked` feito antes, fora do banco).

## Girar uma chave de aplicação

**Quando:** suspeita de exposição da chave, troca de custodiante, política de rotação. **Cobre:** `totp` (as sementes TOTP das contas), `credential` (os segredos de credenciais de equipamentos e o valor de verificação da chave) e `pki` (o arquivo `intermediate.key.enc` da PKI gerenciada). **Não cobre** `artifact`, `recording` nem `TARANTULA_PACKAGE_SIGNING_KEY` (dívida acima).

1. **Backup antes** (o dado recifrado só abre com a chave nova; um erro sem backup não tem volta): [backup-restauracao.md](backup-restauracao.md#backup) e guarde a chave **atual** junto dele. Para `pki`, copie também o diretório `TARANTULA_PKI_DIR`.
2. **Pare o SERVER** (e qualquer processo da aplicação). O comando recusa, sem alterar nada, se houver sessão de login do runtime no banco; a conferência é uma salvaguarda, **não** prova de que o serviço parou (um serviço de pé sem conexão aberta passa por ela).
3. Gere a chave nova (64 hexadecimais, **independente** das outras: o comando recusa repetir qualquer chave da instalação) e entregue-a por `TARANTULA_<NOME>_KEY_NEW` ou por `TARANTULA_<NOME>_KEY_NEW_FILE` (arquivo com a chave; prefira o arquivo, com acesso restrito). A atual vem de `TARANTULA_<NOME>_KEY`; o banco, da credencial de manutenção `TARANTULA_MIGRATION_DATABASE_URL` (a do `migrate`).
4. **Ensaie:** `tarantula-server keys rotate --key credential --dry-run` abre cada registro com a chave atual e conta; não grava nada (prova que a chave atual é a certa).
5. **Gire:** `tarantula-server keys rotate --key credential`. Para `totp` e `credential` é **uma transação**: recifra todas as linhas (as de contas suspensas e de perfis excluídos logicamente incluídas), relê o que o banco guardou e abre **todas** com a chave nova antes do `COMMIT`; qualquer falha desfaz tudo (nada fica misto). No `credential` também confere que a atual é a que a instalação registrou no primeiro `serve` e troca esse valor de verificação. Para `pki`, grava `intermediate.key.enc.new`, abre com a chave nova e só então o renomeia por cima do arquivo antigo (atômico). Auditoria: uma linha `keys.rotated` (ator `console`, só a chave e a contagem). Saída `0` ok, `3` girada **sem** a linha de auditoria (banco sem a migração 0650: registre à mão), `4` recusada (nada alterado).
6. **Troque a variável** `TARANTULA_<NOME>_KEY` pelo valor novo, **remova** `..._KEY_NEW`/`..._KEY_NEW_FILE` e reinicie. **Com a chave antiga o SERVER e o console são recusados** (`serve`, `bootstrap`, `recover-account`, `recover-with-material`, `rotate-recovery-material`, `backup reconcile`): a rotação troca, na mesma transação, o valor de verificação da chave (`totp_key_check`, `credential_key_check`, migração 0650), e todos esses comandos o comparam antes de tocar em qualquer segredo; com a nova, tudo abre. Numa instalação que já existia, a primeira subida depois da migração 0650 registra a chave em uso: suba **uma vez com a chave certa** antes de girar. A conferência de sessões do passo 2 conta também as do console de recuperação (`tarantula_recovery`): feche `rotate-recovery-material` e afins. Verifique: `tarantula-server doctor` e um login com TOTP.

**Falha no meio / voltar atrás:** antes do passo 6, o banco já está sob a chave nova; para desistir, rode a rotação de volta (`KEY` = nova, `KEY_NEW` = antiga) ou restaure o backup do passo 1 **com a chave antiga**. Um **backup feito antes** de uma rotação só restaura com a chave **daquela época**: guarde cada chave com a data e o backup a que ela pertence. **Não provado:** volume grande (a transação é única, dimensionada para milhares de linhas e **não medida**, DEC-015); Windows Server/Ubuntu nativos; SERVER de pé durante a rotação (proibido, só detectado em parte). Registros de idempotência de credenciais gravados com a chave antiga deixam de casar com uma repetição do mesmo pedido (a repetição vira um pedido novo); é inofensivo e expira sozinho.

## Suspensão de organização

**Sintoma/necessidade:** bloquear um cliente (ou uma organização comprometida) sem afetar as outras. **Só o Administrador global** suspende ou reativa uma organização:

```bash
tarantula organizations update --organization MINHA-ORG --if-match 2 --set status=suspended
```

(A revisão vem de `organizations get`; para reativar use `--set status=active`.) **Efeito (DEC-059, DEC-071):** bloqueia sessões e operações **só nessa organização**, preserva o acesso válido a outras organizações e **não cancela trabalho já aceito** no commit durável do SERVER com recibo e ID, mesmo que a entrega ao broker ou ao AGENT esteja pendente: valem a autorização e a validade originais. **Suspender um usuário** (`tarantula users update --set status=suspended`) revoga **todas** as sessões dele; **revogar um vínculo** remove o acesso só àquela organização. Leituras de um Administrador global em organização suspensa são auditadas. **Verificação:** a organização aparece como `suspended` em `tarantula organizations get`; a organização suspensa recebe `403` para quem não é global; as demais seguem normais.

**Risco:** ao **restaurar um backup**, uma suspensão feita depois dele volta ativa: reaplique (checklist de [backup-restauracao.md](backup-restauracao.md#checklist-do-operador-antes-de-liberar)). **NÃO faça:** apagar a organização para "bloquear" (perde histórico e auditoria); contar que a suspensão para uma coleta **já aceita**.

## SERVER indisponível

**Sintoma:** WEB e CLI não conectam; `tarantula doctor` do cliente (no host do SERVER: `tarantula cli doctor`) falha em URL ou TLS; `/healthz/ready` não responde. **Efeito:** os AGENTs seguem coletando e guardando offline (DEC-014); a administração pela CLI/TUI também depende do SERVER (com a **WEB** indisponível e o SERVER no ar, a CLI mantém a administração completa, DEC-033).

**Verificação, nesta ordem:**
1. `systemctl status tarantula-server` e `journalctl -u tarantula-server`: o `ExecStartPre` (`config check`) falha fechado com configuração inválida; rode `tarantula-server config check` com o ambiente do serviço (nunca imprime valores).
2. `tarantula-server doctor --offline` e, com o banco acessível, `tarantula-server doctor`.
3. `tarantula-server migrate status`: banco migrado? (um binário novo contra o banco antigo, e o inverso, **falha**).
4. Se a unidade parou em `failed` por `StartLimitBurst`: corrija a causa e `systemctl reset-failed tarantula-server` antes de `systemctl start tarantula-server`.

**Ação:** corrija a causa raiz (segredo ausente ou ilegível, banco fora, esquema defasado, porta ocupada, lista de senhas ou chave pública inválida). **Risco:** o SERVER **recusa subir** em vez de funcionar degradado quando não consegue ler a manutenção, a cerca de restauração ou a configuração (falha fechada: é proposital). **NÃO faça:** rodar `migrate` às cegas (confira `migrate plan` e faça backup); usar a credencial do dono do schema como login do runtime (o SERVER recusa); desligar a RLS; apontar `TARANTULA_SERVER_BIND` para fora do loopback (o SERVER recusa; use proxy TLS).

## PostgreSQL indisponível

**Sintoma:** erros `database_unavailable`; **o SERVER sai sozinho** (código 1, em cerca de 12 s depois da perda da conexão: falha fechada) e depende de `Restart=on-failure` para voltar [fonte: docs/desenvolvimento/homologacao/carga-2026-11-13.md "~12,5 s depois"]; depois de 5 reinícios em 5 minutos a unidade fica `failed`. **Medido** (1 000 AGENTs virtuais, não é capacidade): com o PostgreSQL reiniciado, **nenhum evento foi perdido nem duplicado** [fonte: docs/desenvolvimento/homologacao/carga-2026-11-13.md "0 evento perdido, 0 duplicado"] e as sessões se recuperaram; o AGENT real segue guardando offline.

**Ação:** devolva o PostgreSQL (volume íntegro, espaço, `pg_hba`, senha dos papéis); confirme `migrate status`; `systemctl reset-failed tarantula-server` se preciso e `systemctl start tarantula-server`. **NÃO faça:** restaurar backup por reflexo (primeiro confirme se os dados estão íntegros: o dado mais novo vive ali); apagar o volume do PostgreSQL; editar o banco com um papel de bypass sem registro. Corrupção real: restauração em ambiente isolado e reconciliação ([backup-restauracao.md](backup-restauracao.md)).

## NATS indisponível

**Sintoma:** `ready` mostra `messaging` como `degraded` ou `unavailable`; `tarantula_messaging_status` nas métricas. **Efeito medido:** reiniciar o NATS durante a carga **não teve efeito visível** em sessões nem em eventos (1 000 AGENTs virtuais) [fonte: docs/desenvolvimento/homologacao/carga-2026-11-13.md "nenhum efeito visível em sessões ou eventos"]; o SERVER continua servindo. O desenho de saída é um outbox transacional (os eventos aguardam a publicação); a retomada depois de uma indisponibilidade **longa** do NATS **não** foi exercitada. Sem `TARANTULA_NATS_URL` a mensageria é **indisponível por configuração** (o SERVER sobe assim).

**Ação:** restaure o NATS (com o armazenamento do JetStream persistente) e confira `ready`. **NÃO faça:** configurar `nats://` para um host que não seja loopback (o SERVER exige `tls://`) nem combinar `TARANTULA_NATS_USER` com `TARANTULA_NATS_TOKEN_FILE` (são exclusivos). **Não provado:** perda do volume do JetStream.

## Falha de sincronização do AGENT

**Sintoma:** `sync_unavailable` no log do AGENT; AGENT parado em `status-agents`; resultados acumulando no spool (o que é seguro). **Verificação:** `tarantula agents get <ID>`, `tarantula agents bindings`, `tarantula-agent diag`, `journalctl -u tarantula-agent` e `tarantula-server doctor` (`agents.tls`, `package.signing`).

| Causa | Como se mostra | Ação |
|---|---|---|
| SERVER fora, rede, DNS ou TLS | `sync_unavailable`; reconexão sozinha | [SERVER indisponível](#server-indisponível); nada a fazer no AGENT |
| Piso de versão (`min_agent_protocol_minor`) | rejeição **final** `PROTOCOL_VERSION` (não retentável); o AGENT continua coletando | atualize o pacote do AGENT, ou baixe o piso (`maintenance set`) |
| Modo manutenção | inscrição `503`; sessões abertas permanecem | aguarde o fim da manutenção |
| Identidade ou vínculo revogado | `AGENT_DISABLED`, `CERTIFICATE_REVOKED`, `BINDING_REVOKED` | emita novo grant e `enroll` (preserva `instance_id` e spool); confirme que a revogação foi intencional |
| Folha antiga (`superseded`) | `SUPERSEDED`, auditoria de suspeita de clonagem | verifique se há **dois AGENTs com a mesma identidade**; reinscreva um deles |
| Certificado vencido | falha de TLS/mTLS | novo grant e `enroll` |
| Relógio ou NTS | `time_sample_rejected` | [relógio não confiável](#relógio-não-confiável) |
| Evento recusado de forma definitiva | `EVENT_CONFLICT` (mesmo id, conteúdo diferente) | **não force**: investigue a origem (duas cópias do `state_dir`?) |
| Banco restaurado e **retido** | SERVER sem canal de AGENT | reconcilie e reinicie ([backup-restauracao.md](backup-restauracao.md)) |

**Risco:** forçar o reenvio apagando o spool perde resultados ainda não aceitos (DEC-025). **NÃO faça:** apagar o spool ou o `state_dir`; copiar o `state_dir` entre máquinas; rodar `init` de novo (ele **recusa** substituir o segredo mestre e `enroll` com identidade instalada sai com 9).

## Terminal remoto recusado ou sem abrir

**Sintoma:** a aba Terminal do dispositivo fica em erro ao conectar. O terminal é só leitura e só pela WEB (DEC-132, DEC-137); aqui só cabe a camada de rede, o resto (grant, AGENT offline, credencial) a tela mostra como estado "indisponível" com o motivo.

| Resposta no aperto | Causa | Ação |
|---|---|---|
| `403 origin_not_allowed` | a URL pública da **instância** (banco) não existe ou não é a origem que o navegador usa (esquema, host, porta), ou o proxy TLS reescreveu o `Origin` | `tarantula instance get`; acerte com `tarantula instance set --if-match <revisão> --set public_url=...` (ou Configurações > Geral); confirme no proxy que o `Origin` passa intacto. A mudança vale em até 30 s. `TARANTULA_PUBLIC_URL` **não** resolve isto |
| `404`/`405` da WEB, ou o navegador não completa o aperto | o proxy não encaminha `/api/v1/terminal/ws` ao SERVER com `Upgrade`/`Connection` (o nginx do pacote já o faz; o proxy TLS da frente pode não fazer) | confira o bloco do nginx da WEB e o proxy da frente ([instalacao.md](instalacao.md#proxy-tls-da-web)) |
| `400 invalid_websocket_handshake` | versão diferente de 13 ou sem o subprotocolo `tarantula.terminal.v1`: um proxy que remove `Sec-WebSocket-Protocol` | passe os cabeçalhos do aperto sem alteração |
| `429 terminal_limit_reached` | 64 conexões que ainda não disseram `hello` | aguarde; quem não se autentica é fechado no prazo |
| conexão cai após cerca de 60 s sem tráfego | o tempo de leitura do proxy da frente (o padrão de muitos é 60 s) é menor que o tempo ocioso da organização | use 660 s ou mais |

**Risco:** abrir o `Origin` (aceitar qualquer origem) para "fazer funcionar" desfaz a proteção contra página de terceiros usando a sessão do operador. **NÃO faça:** reescrever o `Origin` no proxy; colocar o ticket na URL; encaminhar ao SERVER outro caminho além de `/api/v1/terminal/ws`. **Não provado:** esta tabela contra um proxy TLS real (só o nginx do pacote, em `nginx -t`).
