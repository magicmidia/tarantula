# Changelog do SERVER

Notas das versões do SERVER, embutidas no executável e servidas por `GET /api/v1/changelog`. Cada versão tem um título `## <versão> - <data>`, seções `### <nome>` e itens `- <texto>`. O teste `tests/changelog.rs` exige que a primeira versão seja a do build (`Cargo.toml`): ao mudar a versão do pacote, acrescente aqui as notas dela.

## 0.9.0 - 2026-12-11

### Escrita e correções
- Escrita `set_vlan` nos modelos Cisco IOS do catálogo, com persona de laboratório; a restauração de uma versão de configuração passa a ser uma mudança derivada (DEC-019), não restaurável na prévia quando a ação não é reversível.
- Estado da organização no pacote de operação assinado: com a organização suspensa o AGENT adia a escrita e não inicia coleta nova, e não renova prazos (DEC-070/071).
- Validade do pacote de operação configurável (padrão 35 dias, de 32 a 45).

### AGENT, inscrição e serviço
- Revogação e reinscrição de AGENT, com tela de AGENTs na WEB.
- Serviço do Windows (SCM) para AGENT e SERVER, com ACL com dono e `service enroll` do AGENT.
- Chaves de host SSH vistas pelo AGENT chegam ao SERVER como candidatas e divergências, com o alerta `host_key_changed` (protocolo 1.6, com recuo para o anterior).
- Engine ID SNMPv3 fixado por ativo (primeira observação autenticada), coleta SNMPv3 de vizinhos e o alerta `snmp_engine_id_changed`, com decisão por API, CLI e TUI.

### Alertas
- Alertas de armazenamento do AGENT cheio e baixo, de correção automática pulada e de mudança parada por organização suspensa (exceção estreita a DEC-067, DEC-143).

### WEB
- Configurações > Escrita: política de escrita offline com prova recente e autorizações de escrita com revogação.
- Edição de agendas unificada, com `If-Match`.

### Segurança e chaves
- `tarantula-server keys rotate` rotaciona as chaves de aplicação (TOTP, credenciais e PKI) com o SERVER parado; a verificação da chave TOTP pelo console e a independência da chave de gravação no arranque fazem parte dela.
- O bloqueio do segundo fator obrigatório vale em todas as rotas, inclusive na troca de contexto de organização e em `/auth/me/grants`.

### Limitações conhecidas
- Em desenvolvimento: nada disto foi homologado nas plataformas da matriz nem em escala.

## 0.1.0 - 2026-10-23

### Acesso e contas
- Login local com senha e TOTP; sessões opacas com 15 minutos de inatividade e 8 horas absolutas, várias ao mesmo tempo, cada uma listável e revogável.
- Troca de senha e rotação do TOTP com reautenticação; senhas conferidas contra uma lista local assinada e, se a organização ligar, contra a consulta remota k-anonymity (desligada por padrão).
- Primeiro administrador e recuperação de conta pelo console do SERVER, com material de recuperação exibido uma única vez.
- Perfil da conta (nome e e-mail) e último acesso.

### Organizações e permissões
- Organizações (criar, renomear, suspender e reativar), contas, vínculos e os quatro papéis fixos, com o catálogo servido em `GET /roles`.
- Permissões do operador com escopo e validade (excluir ativo, coleta, descoberta, terminal e aplicar mudança) e autorização central no SERVER.
- Leitura da auditoria por administradores, com filtros e sem dados sensíveis; leituras do administrador global sem vínculo são auditadas.

### Inventário
- Ativos por organização com paginação por cursor, idempotência, revisão otimista, filtros e ordenação; sites como cadastro próprio.
- Exclusão lógica e restauração de ativos; a purga física (90 dias, configurável) existe como rotina, ainda sem agendador.
- Agendas de status e grants de inscrição de AGENT; ingestão de eventos de status do AGENT por gRPC com mTLS.

### Segurança e contrato
- Isolamento entre organizações com RLS forçada; o papel de execução não altera nem apaga a auditoria.
- API administrativa descrita em OpenAPI, com erros no formato Problem Details (RFC 9457) e teste de contrato entre as rotas e o documento.

### Operação e escala
- Estado e liberação da cerca de um banco restaurado na API administrativa e na CLI (`tarantula restore-hold get` e `release`), só para o Administrador global, com confirmação explícita e código TOTP novo; as versões de configuração dizem se estão protegidas da retenção (`protected`).
- Atenção ao atualizar: ligar, desligar ou mudar o modo manutenção (`PATCH /maintenance`, `tarantula maintenance set`, tela Configurações > Manutenção) passou a exigir a prova da pessoa (o código TOTP novo, ou a senha atual se o segundo fator da conta está desligado) e, ao ligar ou desligar, a palavra `LIGAR`/`DESLIGAR`; quem chama a API sem esses campos recebe `400`. A recusa fica auditada como `maintenance.denied` e conta no bloqueio do login.
- `tarantula-server models apply-maturity` aplica ao registro o manifesto `models/maturity.json` (estado `validated_simulator`) de forma idempotente, só para entradas com evidência no relatório do laboratório, sem rebaixar nem sobrescrever o que o operador decidiu; exige a migração 0611.
- Atenção ao atualizar: os limites de inscrição de AGENT ganharam tetos de proteção (taxa por janela até 100000, conexões até 65535, origens acompanhadas até 1000000). Um valor já configurado acima do teto impede o `serve` de subir até ser baixado (`tarantula-server config check` acusa `scale_limits`).

### Limitações conhecidas
- Em desenvolvimento: nada disto foi homologado nas plataformas da matriz nem em escala.
- Ainda não há coleta de configuração, terminal remoto, descoberta, políticas, CLI/TUI nem instalador.
