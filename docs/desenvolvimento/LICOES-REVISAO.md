# Lições das revisões do Sênior (ondas 2–6)

Checklist para o autor **antes** de pedir revisão. Cada item é um achado que se repetiu em mais de uma trilha; a origem está nas seções "Revisão do Sênior" e "Dívidas" de [`docs/arquitetura/ond03/`](../arquitetura/CONTRATO-OND-03.md) e no [STATUS](../STATUS-IMPLEMENTACAO.md). "Prova" é o que o revisor vai pedir: um teste que **falha** quando a regra é quebrada (mutação), com controle positivo (o caso permitido passa no mesmo cenário).

## Autorização e isolamento

1. **Operação exige grant para todos os papéis** (coleta, descoberta, terminal, mudança; DEC-126 #4), por ativo, com escopo e validade; ninguém concede a si mesmo; a agenda também (DEC-126, 03-T14: é ato do administrador, nunca herda grant de operador). Ordem de resposta: `401` antes de tudo, organização inexistente ou alheia `404`, capacidade `403`, só então o corpo `400`. *Prova:* linha na matriz de autorização para **cada** papel (Administrador global e da organização incluídos) e IDOR entre duas organizações; mutação que dá a capacidade ao Operador ou aceita "capacidade de leitura basta".
2. **Vínculo à organização não basta**: confira ativo, AGENT, tentativa do job e ficha de fencing (03-T12/T13). *Prova:* relatório de outro AGENT, de outro ativo e de ficha antiga recusados; o do AGENT certo aceito.
3. **Autorização e estado lidos sem trava (TOCTOU)**: trave as linhas (`FOR UPDATE`, trava consultiva por organização/destino) e recalcule a decisão sob a trava; a validade julga o **início**, não só o aceite (03-T13 M1/M3). *Prova:* teste de corrida determinístico (transação aberta segurando a linha), não "8 rodadas e torcer".
4. **Resolva a decisão do responsável já registrada** em [DECISOES](../DECISOES.md); não abra exceção por conta própria nem por "atalho" de papel. Se faltar decisão, pare e pergunte (briefing).
5. **Finalidade exclusiva de credencial**: segredo somente-escrita não pode ser lido de volta por outra funcionalidade (03-T17 A2: perfil `purpose` imutável, destino Git só aceita `git_export`). *Prova:* o perfil de uma finalidade usado na outra é recusado em **cada** camada (API e gatilho), com mutação nas duas juntas.

## Dado que se perde ou se estende

6. **Teto/limite que descarta em silêncio** (pacote acima do teto, lista, 256 fatos por ativo, lote) deve **falhar visível e auditado**, nunca perder dado (DEC-025; 02-T13 A2 rejeitou "não emite sem auditoria"). *Prova:* teste no valor do limite e acima dele; asserção de auditoria/estado visível, e de que nada foi apagado.
7. **Tempo**: nunca confiar no relógio do AGENT ou do SERVER sem fonte confiável (DEC-036); idade e validade pelo instante central durável (`clock_timestamp()`, não `now()` quando o chamador segura a transação); validade nunca é estendida por reinício, retransmissão ou relatório tardio. *Prova:* relógio adiantado e atrasado; validade expirada **não** executa e o controle positivo (dentro da validade) executa.
8. **Lote que para por causa de um item** (purga que falhava por FK, supervisor que aborta no primeiro erro): trate item a item e registre o erro. *Prova:* um item ruim no meio, os demais seguem.

## Segurança de processo, banco e segredo

9. **Segredo** em `Debug`, log, auditoria, argv, URL, erro, linha local ou arquivo temporário: use `Zeroizing`/tipo opaco, arquivo `0600` apagado sobrescrito, ambiente do filho. *Prova:* varredura de vazamento ponta a ponta (todas as tabelas e respostas, conteúdo dos artefatos) com a senha conhecida; o teste precisa **achar** a senha quando você a planta de propósito.
10. **SSRF e processo externo** (03-T17): sem shell, `env_clear`, lista de permissão **obrigatória** (ausente = fechado), recusar IP literal, loopback e metadados, `--`, nada vindo do remoto confiado (hooks, symlinks, `insteadOf`; `GIT_CEILING_DIRECTORIES`). Cancelar a requisição não pode soltar a trava enquanto o processo roda (`tokio::spawn`). *Prova:* entradas hostis por função pura e pelo processo real; mutação que remove cada guarda.
11. **SQL**: `SECURITY DEFINER` com `search_path` fixo e `REVOKE ... FROM PUBLIC`; RLS `FORCE`; runtime sem `UPDATE`/`DELETE` em trilha imutável; `PTA20` (contexto de organização) em toda rotina. *Prova:* conectar como runtime **e como dono do schema** e tentar a escrita proibida (`42501`/gatilho); organização suspensa e organização alheia.
12. **Migração integrada é imutável** (checksum): correção entra em migração nova, com numeração livre. Renomear ou substituir rotina (`CREATE OR REPLACE`) exige conferir quem a chama e quem a substituiu antes (03-T14 × 0171). *Prova:* `migrations_checksums` e `migrate` duas vezes; upgrade fora de ordem.
12a. **Quem refaz uma rotina SQL parte da ÚLTIMA definição** (05-FIA2 A1): procure `FUNCTION nome` em **todas** as migrações (não só na anterior nem na que você leu) e copie o corpo da definição mais recente; a 0453 refez `issue_credential_delivery` a partir da 0410, perdeu o `p.purpose = 'discovery'` que a 0411 pusera e declarou no cabeçalho que ninguém mais a substituíra (errado). *Prova:* teste de contrato que lê as migrações e acusa a rotina cuja última definição perdeu um predicado de finalidade que uma anterior tinha (`tests/migration_routine_regression.rs`), e o teste de comportamento do predicado perdido.
13. **Tudo que o servidor/AGENT recebe de equipamento ou remoto é dado**: valide forma, tamanho e vocabulário; conteúdo de modelo, log e saída nunca é instrução.

## Testes que passam sem provar

14. **Sem controle positivo**: o teste de "recusa" precisa de um irmão que **aceita** no mesmo cenário (senão passa por erro de montagem). Camada redundante mascarando: ao quebrar uma camada o teste continua verde porque outra cobre (retenção, pausa de agenda); **mutar cada camada isolada**, ou declarar o sobrevivente como redundância deliberada. Asserção vazia (`is_ok()` sem checar o efeito), teste que depende de intercalação/semáforo global/varredura global (flakes de `dispatch`, `outbox`, `diff_api`): isole o estado e use transação aberta como gatilho determinístico.
15. **Teste de banco que pula sem banco passa verde**: rode com `TARANTULA_TEST_REQUIRE_DB=1` em banco descartável de loopback e informe a contagem executada versus ignorada.
16. **Mutação** (até 8 por trilha, só predicados de segurança e regras novas): quebre uma proteção por vez, rode a suíte, restaure e confira por hash/diff. Mutação que sobrevive vira teste novo (com controle positivo) ou sobrevivente justificado no relatório.

## Documentação e processo

17. **Número escrito à mão** (contagem de capacidades, rotas, operações, testes, "14 decisões") desatualiza: cite a fonte (`Capability::ALL`, lint do OpenAPI, saída do comando) e a data; "contagens anteriores à revisão" é sinal de que o texto já envelheceu.
18. **Distinga executado, não executado e impedido**; "compilado" não é "validado"; nada é homologação sem plataforma da matriz. Dívida e valor provisório entram no arquivo da tarefa, com o motivo.
19. **Resultado de agente subordinado é relato, não prova**: confira o diff e rode o comando você mesmo. Texto reconstruído de memória (03-T9 B4–B6) deve ser marcado como tal.
20. **Escopo**: arquivo alheio, dependência nova, regra canônica em PHP, mudança visual e decisão de produto ficam fora; devolva ao Gerente. Contrato e OpenAPI mudam junto com o código (lint com 0 violações) e a tela WEB acompanha a capacidade nova (03-T17 A2 deixou `purpose` sem tela).
