# Backup e restauração

Parte de [docs/operacao](README.md). Backup e restauração **coordenados** do SERVER (07-T5): `pg_dump` em formato custom, os arquivos de artefatos e um manifesto com SHA-256. Fonte e prova: `docs/arquitetura/ond07/07-T5-backup-restauracao.md`. A ferramenta é o subcomando `tarantula-server backup`; **criar e restaurar o pacote só existe no console do host do SERVER** (precisa das credenciais privilegiadas do banco e de `pg_dump`/`pg_restore`, que o serviço não tem); o **estado da cerca e a sua liberação** também estão na API administrativa e na CLI `tarantula` (07-T16, abaixo).

**O que NÃO foi provado** (leia antes de confiar): nenhum teste em Windows Server nem em Ubuntu nativo (só Windows 11 local e PostgreSQL em Podman); `pg_dump`/`pg_restore` de versão **menor** que o servidor; TLS no banco com CA própria; restauração em **cluster vazio** (os papéis são pré-requisito); medição de tempo e tamanho (nada aqui é capacidade medida, DEC-015); ensaio com o AGENT real reconectando ao SERVER restaurado. Um **ensaio de restauração** com o seu pacote real é a prova que importa: veja [Ensaio de restauração](#ensaio-de-restauração).

## O que entra e o que nunca entra no pacote

O pacote é um **diretório** (mova, copie e arquive como quiser; a ferramenta não depende de `tar` nem de `zip`):

```text
<pacote>/
  manifest.json
  database.dump                      pg_dump --format=custom do banco inteiro, sem os dados de restore_hold
  artifacts/<160 hex>.tae            payload selado de um evento de AGENT
  artifacts/config/blobs/<64 hex>/<32 hex>.tab   artefato de configuração selado
```

- **Nunca entram**: as chaves da instalação (`TARANTULA_TOTP_KEY`, `_CREDENTIAL_KEY`, `_ARTIFACT_KEY`, `_PKI_KEY`, `_PACKAGE_SIGNING_KEY`, `_RECORDING_KEY`), sementes TOTP em claro (no banco só existe o cifrado), o diretório e as chaves privadas da PKI, o ambiente do processo, o diretório de trabalho da exportação Git, o *staging* de upload, a fila pendente do S3 e a linha da cerca. Só arquivos com nome no formato que o SERVER usa entram como artefato (lista de permissão); *symlinks* e qualquer outro arquivo ficam de fora.
- **Consequência crítica: o pacote sem as chaves não restaura nada útil.** Tudo que é segredo dentro dele está selado com uma chave que **não** está nele. **Guarde as chaves FORA do host e fora do pacote**, junto de um registro de qual chave pertence a qual instalação (perder uma inutiliza o que ela selou: TOTP dos usuários, credenciais de equipamento, artefatos, gravações de terminal). **Se girar uma chave** (`tarantula-server keys rotate`, [runbooks.md](runbooks.md#girar-uma-chave-de-aplicação)), **faça um backup antes e outro depois**, e guarde a chave de cada época com o backup que ela abre: um pacote feito **antes** da rotação só restaura com a chave **antiga** e um feito **depois**, só com a nova. No exemplo OCI, `gen-secrets.sh` já avisa: guarde uma cópia fora do host.
- **O pacote não é cifrado de novo**: os dados não secretos mas sensíveis (inventário, auditoria, e-mails) dependem de **onde** o pacote fica. Guarde-o em volume com acesso restrito e cifrado pelo sistema. No Unix a ferramenta cria `0700`/`0600`; no Windows vale a ACL herdada e ela **não é verificada** (crie o destino com ACL restrita).
- Integridade: SHA-256 de cada parte no manifesto. **Guarde o `pin`** (o SHA-256 do próprio `manifest.json`, impresso por `backup create`) **fora do pacote** e passe-o em `--expect-manifest-sha256`: sem o pin, quem reescreve uma parte e o manifesto juntos passa. Autenticidade por assinatura não existe (exigiria uma chave nova).

## Backup

```bash
tarantula-server backup create --out /srv/backup/tarantula-AAAAMMDD --artifacts /var/lib/tarantula-server/artifacts
```

- Variável: `TARANTULA_BACKUP_DATABASE_URL` com um papel **privilegiado** (superusuário ou `BYPASSRLS` com leitura total): um papel que a RLS filtra faz o `pg_dump` **falhar** e o diretório parcial é apagado. Rode **no host do SERVER**; não há API.
- **Banco primeiro, arquivos depois**: o arquivo de um artefato é gravado antes de a linha que o nomeia confirmar, então os arquivos copiados depois do dump cobrem toda linha do dump (um arquivo a mais é órfão e inofensivo; uma linha sem arquivo seria dado perdido).
- Para um backup **sem ingestão nova** (upgrade, mudança de ambiente), siga o roteiro de [operacao.md](operacao.md#upgrade): manutenção, **parar o SERVER**, só então o backup. O modo manutenção sozinho não basta, porque não bloqueia a ingestão gRPC.
- Programas: `pg_dump`/`pg_restore` no `PATH`, ou `TARANTULA_PG_DUMP`/`TARANTULA_PG_RESTORE`. Sem shell, sem senha em `--dbname`; a senha vai só no ambiente do filho. A saída de erro das ferramentas **não é repassada** (pode trazer servidor, usuário ou dado): vira um código fixo.
- Sem `--artifacts` e sem `data/artifacts`, o pacote sai sem artefatos (instalação sem canal de AGENT). Um caminho **digitado ou exportado** que não existe é erro, nunca "pacote sem artefatos" por engano.
- **A ferramenta nunca apaga um pacote** (não há `prune`). Cada pacote é completo e independente. Sugestão **provisória e não medida**: diário, manter 7 diários e 4 semanais, e um pacote por versão antes de cada atualização; a rotação é do agendador do operador. A retenção central de DEC-027 não se aplica ao pacote.
- **RPO = idade do backup**: eventos que o AGENT recebeu como confirmados depois do backup já foram apagados por ele e **não voltam**. RPO menor exige replicação ou arquivamento de WAL (fora do escopo).
- S3 opcional e `config-s3-pending` não entram (o local é a cópia canônica, DEC-044; o S3 se repovoa pelo dreno).

Saída: JSON em stdout; erro em stderr como `backup: <código>`; **nunca** URL, senha, caminho da máquina nem texto de biblioteca. Códigos de saída: `0` ok; `2` uso; `3` só órfãos; `4` falha (inclui "restaurou, mas há linha sem arquivo": o JSON no stdout diferencia).

## Verificar um pacote

```bash
tarantula-server backup verify /srv/backup/tarantula-AAAAMMDD --expect-manifest-sha256 PIN-GUARDADO-FORA-DO-PACOTE
```

Confere manifesto, pin, tamanho e SHA-256 de cada parte e que **não há nada a mais** no diretório. Sem banco, sem processo. Provado: recusa byte adulterado, pin errado, parte ausente e arquivo a mais (`unexpected_file`).

## Restauração (ambiente isolado, despacho desligado)

**Restaure primeiro num ambiente isolado**, nunca por cima de dado vivo: a ferramenta recusa banco **não vazio** e diretório não vazio (`target_not_empty`, `artifact_dir_not_empty`).

1. **Pré-requisitos**: um cluster PostgreSQL com os papéis do Tarântula (o mesmo preparo da instalação: `tarantula_owner`, `tarantula_runtime`, `tarantula_recovery`, os logins), um banco **vazio** e um diretório de artefatos **vazio**. O dump preserva dono e GRANTs, por isso os papéis precisam existir antes.
2. **Verifique** o pacote (comando acima).
3. **Restaure** (variável `TARANTULA_RESTORE_DATABASE_URL`, papel privilegiado **no banco vazio**):

```bash
tarantula-server backup restore /srv/backup/tarantula-AAAAMMDD --artifacts-to /var/lib/tarantula-server/artifacts --expect-manifest-sha256 PIN-GUARDADO-FORA-DO-PACOTE
```

   Recusa, **antes de tocar no destino**: pacote com a última migração anterior à **0512** (`schema_too_old`: os predicados de liberação rodam no banco restaurado e são os do esquema do pacote), migração que este binário não conhece (`schema_newer`: pacote do futuro) e versão conhecida com checksum diferente (`schema_diverged`). Um pacote **mais antigo** que o binário (a partir da 0512) restaura e o relatório diz `pending_migrations`: rode `migrate` antes de `serve`. O `database.dump` é copiado para um diretório privado ao lado do destino e o SHA-256 é calculado **na cópia** (a verificação e a leitura do `pg_restore` não ficam separadas no tempo).
4. **Confira banco e arquivos** (somente leitura):

```bash
tarantula-server backup check --restored --artifacts /var/lib/tarantula-server/artifacts
```

   Variável: `TARANTULA_RESTORE_DATABASE_URL` com `--restored`, ou `TARANTULA_BACKUP_DATABASE_URL`. **Ausente** = a linha nomeia um arquivo que o disco não tem (dado que o banco prometeu: saída 4); **órfão** = arquivo que nenhuma linha nomeia (inofensivo, listado, saída 3); limpo = saída 0.
5. **Instale as chaves originais** da instalação (as mesmas do backup) no ambiente do SERVER restaurado.
6. **`backup status`** deve dizer `held` (e o id do pacote). Variável: `TARANTULA_DATABASE_URL`.

```bash
tarantula-server backup status
```

7. **Suba o SERVER**: em banco `held` ele serve **só a API administrativa**: **sem canal de AGENT** (nada é entregue ou recebido, nenhum certificado renovado, nem artefatos, retenção, S3, Git ou avaliação), **sem broker** e **sem** notificações, agendas, worker de mudanças, varredor de alertas e supervisor de jobs. A API fica no ar para o administrador olhar e cancelar o que bloqueia. Se o estado da cerca não puder ser lido, **o SERVER não sobe**.

A cerca é **por construção**: o pacote leva a tabela `restore_hold` **sem os dados**, e a tabela vazia lê `held`; quem restaurar à mão o mesmo dump também fica retido. O `hold` (rotina executada na restauração) **revoga**, na mesma transação: todas as sessões, os tokens de conta de serviço ativos, as autorizações de escrita offline emitidas e não usadas, e as concessões `change.apply` e `terminal.open` ativas (causa `restored`); audita `restore.held` só com números. **Certificados e vínculos de AGENT e convites de inscrição não são tocados** (checklist).

### Checklist do operador antes de liberar

O que a ferramenta **não** desfaz (volta ao estado do backup; o console o lembra):

| Item | O que fazer |
|---|---|
| Usuários ou organizações **suspensos** depois do backup | voltam ativos: suspenda de novo |
| Vínculos e papéis **revogados** depois do backup | voltam: revogue de novo |
| **Senha e TOTP trocados** depois do backup | voltam os antigos: peça nova troca |
| **Certificados e vínculos de AGENT revogados** e convites de inscrição | voltam: reaplique as revogações a partir de uma exportação feita fora do banco (`tarantula-server pki status --export-revoked`) e revogue os convites que ainda valem |
| **Material de recuperação** | restaurar um backup pode reativar um material antigo: **gire-o** depois (`rotate-recovery-material`) |
| Trabalho de **leitura** despachado depois do backup | pode ser repetido (a coleta idêntica é deduplicada por hash no mesmo ativo) |
| **Eventos** que o AGENT recebeu como confirmados depois do backup | já foram apagados por ele e **não voltam** (RPO) |
| **Outbox** publicado depois do backup | pode ser publicado de novo; notificações podem repetir |
| O que foi **expurgado pela retenção** depois do backup | volta, e a retenção o expurga de novo depois da liberação |
| Mudança em `requested`, `authorized` ou `prepared` sem job (ou com job só `accepted`) | **cancele** pela API antes de liberar: ela é a única repetição sem volta (nova escrita no equipamento) |

Uma autorização assinada que o **AGENT já recebeu** continua válida **no AGENT** até o prazo dela (ele a verifica sozinho, offline): a revogação não alcança um AGENT isolado.

### Reconciliar (liberar a cerca)

```bash
tarantula-server backup reconcile
```

Console **interativo** (recusa sem terminal), com `TARANTULA_RECOVERY_DATABASE_URL` e `TARANTULA_TOTP_KEY`. Autentica um **Administrador global** (login, senha e TOTP), mostra o resumo do estado herdado do backup (jobs por estado, eventos pendentes do outbox, último recibo de AGENT, última auditoria), pede a palavra `LIBERAR` e uma observação (até 500 caracteres) e libera numa **única transação** que consome o passo do TOTP. **Recusa** (`55006`) enquanto houver mudança que o worker ainda poderia entregar ao AGENT. **Não altera mudanças nem jobs**: o job `change.apply` em `dispatched`/`running` segue como o backup o conhecia e, depois do reinício, o worker de mudanças o trata pelo caminho normal (com auditoria e evento no outbox). O job de **leitura** que o backup conhece como `running` vira `uncertain` no primeiro ciclo do supervisor e **nunca** é redespachado sozinho (DEC-128 #5); **restaurar não repete trabalho**. Tentativas recusadas (senha, TOTP) são auditadas (`restore.reconcile_denied`, só o login digitado). Depois, **reinicie o SERVER**: o reinício é a segunda chave, o processo não liga o canal sozinho.

#### Pela API e pela CLI (07-T16)

O mesmo núcleo do console (`release_restore_hold`) atende a API administrativa, para quem opera pela CLI `tarantula` ou (em trilha seguinte) pela WEB, sem o console do host:

```bash
tarantula restore-hold get
tarantula restore-hold release --set confirmation=LIBERAR --set note="conferi o checklist e cancelei as mudanças pendentes"
```

- `GET /api/v1/restore-hold` (`restore-hold get`) mostra `state` (`held`/`live`), o pacote de origem, quem liberou e o resumo (`jobs` por estado, `changes_to_cancel`, `outbox_pending`, último recibo de AGENT, última auditoria). `restart_required: true` diz que o banco já está `live` mas **este processo** ainda roda como subiu, retido: **reinicie o SERVER**. A liberação pela API **nunca** liga o canal dos AGENTs.
- `POST /api/v1/restore-hold/release` (`restore-hold release`) é **irreversível** e exige, no corpo, a palavra `LIBERAR` (`confirmation`), a observação da auditoria (`note`, até 500 caracteres) e um código TOTP **novo** da pessoa (`totp_code`, que a CLI lê do prompt mascarado), além de `Idempotency-Key`. Código errado ou já usado: `403 reauthentication_failed` (conta para o bloqueio do login e é auditado como `restore.reconcile_denied`); `409 restore_changes_pending` enquanto houver mudança que o worker ainda poderia entregar (cancele pela API e repita; nenhum código é gasto); `409 restore_not_held` num banco que não está retido. Repetir a mesma chave com a mesma observação devolve a resposta guardada, sem segunda auditoria.
- **Só o Administrador global, pela sessão de uma pessoa**: papel de organização e token de conta de serviço recebem `403`; sem token, `401` antes de tudo. Não é operação sobre equipamento, então não há concessão (DEC-126 #4). Com o modo manutenção ligado esta escrita responde `503` como as demais: desligue-o antes (`tarantula maintenance set`).
- Cinco recusas erradas seguidas travam **o login do administrador** por 15 minutos (o mesmo bloqueio do login e da troca de senha).

## Ensaio de restauração

`tools/restore_drill.py` exercita `backup` de ponta a ponta em bancos **descartáveis e em loopback**, com PASSA/FALHA por passo (só biblioteca padrão; o ensaio nomeia os bancos `tarantula_drill_<hex>_src|dst` e **só esses são apagados**):

```bash
python -X utf8 tools/restore_drill.py --self-test
python -X utf8 tools/restore_drill.py --package /srv/backup/tarantula-AAAAMMDD
```

- `--self-test` cria uma origem própria, migra, semeia, faz o pacote e o restaura, e confere tudo (16 passos no teste do binário real: pacote verificável, adulteração recusada, restauração só em banco vazio, retido, dono preservado, sessões revogadas, verificador, segunda restauração recusada).
- `--package DIR` ensaia a restauração de um pacote **real** num banco **novo e vazio**, sem tocar no banco de origem.
- Ambiente: `TARANTULA_DRILL_SUPERUSER_URL` (papel privilegiado que cria e apaga os bancos do ensaio), `TARANTULA_DRILL_OWNER_URL` (só no `--self-test`) e, opcionalmente, `TARANTULA_DRILL_OWNER_ROLE`. As variáveis `TARANTULA_DRILL_*` são só do ensaio e vão no ambiente, nunca na linha de comando.

Faça o ensaio com um pacote real **antes** de precisar dele, e cronometre: o tempo e o tamanho reais da sua instalação são medidas que este manual não tem.

## Limitações conhecidas

- **Verificador em memória**: um caminho por linha (proporcional ao número de linhas); com centenas de milhões de recibos pede fusão por fluxo ordenado (provisório, a reestimar com a carga).
- `manifest.json` cresce com o número de arquivos (cerca de 250 bytes cada; teto de leitura provisório).
- Windows: a ACL do pacote e do diretório restaurado não é verificada.
- O estado e a liberação da cerca têm API e CLI (07-T16) e a tela WEB Configurações > Manutenção (07-T17); criar e restaurar o pacote não têm (exigem o host). `doctor` e `config check` ainda não mostram um banco `held` como `degraded`.
