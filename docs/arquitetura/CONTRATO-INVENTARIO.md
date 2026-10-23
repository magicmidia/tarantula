# Contrato inicial do inventário de ativos

Este contrato concretiza o recorte mínimo executável do inventário, com base no modelo Asset e nos estados de `SDD-001`, na autorização aprovada em DEC-075 e no isolamento definido em DEC-013/041. Ele complementa esses documentos; não representa cobertura integral da plataforma de ativos.

## Modelo

Cada ativo pertence a exatamente uma organização. `hostname` é obrigatório, normalizado para minúsculas e único sem distinção de caixa dentro da organização. `display_name` é opcional e assume o hostname quando ausente. `management_ip` aceita IPv4 ou IPv6 e é armazenado em forma canônica. Vendor, platform, model, serial, versão de sistema, rack, tenant, função, ambiente e criticidade são texto opcional limitado a 160 caracteres. O site deixou de ser texto livre (01R-T6): é uma entidade da organização (seção “Sites”) e o ativo guarda `site_id`; `site` na resposta é só o espelho, somente leitura, do nome.

`tags` é uma lista de até 32 rótulos únicos, cada um limitado a 64 caracteres. `custom_fields` é um objeto JSON limitado a 8 KiB para extensões sem alterar o schema comum. Campos personalizados não são um mecanismo para guardar credenciais, certificados ou outros segredos. Identidade de Agent e perfil de credencial ficam fora deste contrato e serão vinculados pelas ondas de enrollment e cofre.

O estado administrativo é um de `planned`, `active`, `maintenance`, `decommissioning` ou `decommissioned`. O estado observado é separado e começa `unknown`; valores observados permitidos são `reachable`, `unreachable`, `degraded`, `auth_failed` e `collection_failed`. Nesta fatia, apenas o estado administrativo é editável. Coletas futuras serão a autoridade do estado observado.

Descomissionar preserva o registro e o histórico. A exclusão é lógica, restaurável e separada do descomissionamento (seção “Ciclo de vida: exclusão e restauração”). Campos opcionais podem ser removidos explicitamente durante edição usando `clear_fields`; campos omitidos permanecem inalterados. `revision` aumenta a cada edição.

## Acesso e API

Leitor consulta. Operador e Administrador da organização consultam, criam e editam ativos somente em uma organização ativa à qual têm vínculo ativo. Administrador global pode administrar qualquer organização; essas leituras e alterações geram eventos de auditoria. RLS no PostgreSQL reforça o escopo em cada linha.

- `GET /api/v1/organizations/{organization_id}/assets` usa cursor keyset, padrão 50 e máximo 100 registros por página. Ordenação por `sort` (`hostname` padrão, `vendor`, `status`, `updated_at`, com `-` para decrescente); toda ordenação é total (empate pelo id), então a decrescente é a exata inversa da crescente, e o cursor pertence à ordenação que o gerou (outro `sort` com o mesmo cursor é `400`). `q` faz busca literal sem distinção de caixa em hostname, nome, IP de gerenciamento, fabricante, modelo e nome do site; `status`, `observed_status`, `tag` (exata, com caixa), `site_id` e `vendor` (sem distinção de caixa) filtram e se combinam. Os filtros são preservados entre páginas e não mudam o escopo definido pelo SERVER. A listagem nunca devolve ativo excluído; `deleted=only` lista os excluídos e exige o direito de restaurar.
- `GET .../assets/{asset_id}` devolve o ativo com `ETag`; ativo excluído responde `404`. Auditoria de leitura (DEC-105) `asset.read` só para o administrador global sem vínculo.
- `POST /api/v1/organizations/{organization_id}/assets` cria com `Idempotency-Key`; repetição igual devolve o mesmo recibo, chave repetida com conteúdo diferente conflita.
- `PATCH /api/v1/organizations/{organization_id}/assets/{asset_id}` edita campos fornecidos com `If-Match` e `Idempotency-Key`; revisão obsoleta retorna 412.

Erros usam Problem Details, e WEB encaminha as chamadas sem duplicar regras ou persistência. A listagem operacional mostra estado administrativo e observado em colunas distintas.

## Sites (01R-T6)

Um site pertence a exatamente uma organização: `name` (1 a 160 caracteres, sem controle, único na organização sem distinção de caixa), `description` opcional (até 500), `cidrs` opcionais (até 32 redes canônicas `endereço/prefixo`, sem bits de host e sem repetição, IPv4 ou IPv6) e `revision`. O ativo referencia o site por `site_id` com chave estrangeira **composta** `(organization_id, site_id)`: um ativo (ou um grant de operador com escopo `site`) nunca aponta para site de outra organização, nem por erro de código. Na entrada, `site_id` é o campo canônico; `site` (nome) segue aceito por compatibilidade e é resolvido, sem distinção de caixa, para um site **existente** da organização (`errors.site = unknown_site` se não houver, sem criar site por texto livre); informar os dois exige que concordem (`conflicts_with_site_id`); `clear_fields` aceita `site` ou `site_id`.

- `GET/POST /organizations/{o}/sites` e `GET/PATCH/DELETE /organizations/{o}/sites/{site_id}`: leitura para qualquer membro de organização ativa (Leitor, Operador, administradores), escrita para Administrador da organização e global (`SiteManage`); cursor keyset por `lower(name), id`; `q` busca no nome; `If-Match` e `Idempotency-Key` nas mutações; `409 site_name_exists`; auditoria `site.created|updated|deleted` e, na leitura, só para o administrador global sem vínculo (`site.listed|read`, DEC-105).
- Exclusão: física e restrita. `409 site_in_use` enquanto algum ativo (inclusive excluído logicamente, ainda dentro da retenção) referencie o site ou exista grant de operador ainda utilizável com escopo nele; grants encerrados ou revogados do site saem junto (o histórico fica nos eventos de auditoria).
- Migração `0046_sites.sql` (expansão): cria um site por organização e por texto distinto de `assets.site` (comparação sem caixa e sem espaços nas pontas; mantém a grafia mais usada, empate pela ordem alfabética; texto vazio ou só espaço não cria nada) e liga cada ativo; é idempotente (`ON CONFLICT DO NOTHING` e só liga ativo sem site) e **não apaga nem altera** a coluna legada `assets.site`, que a aplicação deixou de ler e escrever e que uma migração de contração futura removerá.
- Prova: `tests/sites.rs` (ciclo completo, unicidade, CIDR, papéis, organização alheia, FK composta direto no banco, RLS, migração com dados reais e reexecução do preenchimento) e a matriz `tests/authorization_matrix.rs`.

## Ciclo de vida: exclusão e restauração (01R-T7, DEC-075, P-11)

- `DELETE .../assets/{asset_id}` (com `If-Match` e `Idempotency-Key`) faz a exclusão **lógica**: exige o ativo em `decommissioned` (`409 asset_not_decommissioned`), a revisão atual (`412`) e a capacidade `AssetDelete`: o Administrador da organização e o global a têm por papel; o Operador só com um grant `asset.delete` em vigor cuja organização, site, tag ou ativo cubra **aquele** ativo (`403` caso contrário); Leitor nunca. O registro permanece (histórico, agendas) pelo período de retenção, some de listagens, resumo, detalhe e edição, e o hostname fica livre na hora (a unicidade vale entre ativos vivos). A auditoria `asset.deleted` registra o grant que autorizou.
- `POST .../assets/{asset_id}/restore` desfaz a exclusão (o ativo volta `decommissioned`): administradores por papel, operador com o grant que cubra o ativo; `409 asset_not_deleted` se não estiver excluído, `409 hostname_in_use` enquanto outro ativo vivo usar o hostname, `412` para revisão obsoleta. Para quem não pode restaurar, um ativo excluído é indistinguível de um id que nunca existiu (`404`, nunca um `403` que confirmaria a existência).
- Purga física (P-11): `tarantula.purge_deleted_assets()` (e `assets::purge_deleted_assets`) remove os ativos excluídos há mais do que `inventory_settings.asset_purge_after_days` (90 por padrão; 1 a 3650; alterado por SQL até a API de configuração da instalação ganhar o campo), junto com agendas de status, eventos de status e grants com escopo no ativo, e grava um evento de auditoria de sistema `asset.purged` (id do ativo, instante da exclusão e retenção) por ativo; o recibo durável dos eventos do AGENT permanece. Ainda não há agendador; o histórico de versões seguirá a retenção de DEC-027 quando existir. Banco: `deleted_at`/`deleted_by` em par, só com `status = decommissioned`; o runtime não tem DELETE em nenhuma dessas tabelas, apenas a rotina executada pelo dono.
- Prova: `tests/assets_lifecycle.rs`.

## Verificação e limites

`Tarantula-SERVER/tests/assets_api.rs` exercita criação, repetição idempotente, paginação, leitura por Leitor, negação de escrita do Leitor, edição, limpeza de campo opcional, conflito de revisão e isolamento/controle transacional no PostgreSQL descartável. Organização invisível pela RLS retorna 404 para evitar enumeração. `Tarantula-WEB/tests/Feature/ServerSessionFlowTest.php` verifica a página e o encaminhamento das mutações pela sessão de servidor.

Esta entrega ainda não inclui agente/descoberta, credenciais, topologia, importação em lote, cliente CLI/TUI nem inspeção visual em browser desta nova tela. Os grants de operação existem desde 01R-T5 (ver CONTRATO-OND-01 §6). Nenhuma compatibilidade com fabricantes ou escala medida é inferida do cadastro.

## Atualização observada pelo AGENT

Eventos autenticados do AGENT podem carregar o contrato versionado `AgentStatusEvent` (`tarantula-contracts`, prefixo `TARANTULA_AGENT_STATUS_V1`) com o ID do ativo e estado observado. O SERVER verifica identidade/vínculo e a existência do ativo na mesma organização; a confirmação do status e o recibo central são atômicos. `observed_status_at` usa o instante de commit do SERVER para ordenar eventos/replays; o horário informado pelo AGENT permanece proveniência e não autoridade temporal. Eventos opacos continuam armazenados, mas não alteram inventário. Esse caminho não substitui a futura coleta real por protocolo nem concede permissão de escrita.
