# Revisão de segurança global, parte automatizável (07-T11)

Parte do contrato da OND-07 (roadmap 07-T11; DEC-013, 105, 126, 134). Trilha `SEC`. Resultados e achados: [seguranca-global.md](../../desenvolvimento/homologacao/seguranca-global.md). Nenhuma regra de produto mudou.

## Arquivos

| Arquivo | Papel |
|---|---|
| `Tarantula-SERVER/tests/idor_sweep.rs` | varredura IDOR gerada do OpenAPI (banco descartável, organizações A/B) |
| `Tarantula-AGENT/tests/fuzz_inputs.rs` | fuzz determinístico dos parsers de entrada (Telnet, protobuf da sessão, pacotes assinados, modelo JSON, BER) |
| `tools/secret_scan.py` | varredura de segredos do repositório versionado, com allowlist exata e `selftest` |
| `deny.toml` | política do `cargo deny check` (advisories, licenças, bans, fontes) |

## Varredura IDOR (`idor_sweep.rs`)

O conjunto de rotas vem de `protocol/admin.openapi.yaml` (leitor próprio, sem YAML). Uma rota nova com `{organizationId}` entra na varredura sozinha; o que exige decisão humana falha o teste:

* uma operação fora de `/organizations/{organizationId}` que não esteja em `global_table` (com a razão: pública, própria, filtrada, administração da instalação, sessão alheia), ou linha obsoleta da tabela;
* um parâmetro de caminho novo que não esteja em `param_table` (semeado com linha real da B, aleatório ou literal);
* uma operação nova com corpo cujo corpo `{}` receba `400` antes da autorização: acrescentar o corpo bem formado em `valid_body` (o extrator do corpo roda antes do handler; ver F1).

Provas, todas com controle positivo na mesma cena: `401` antes de tudo (sem token, forjado, malformado, sessão revogada) com o mesmo corpo para B e para organização inexistente; para administrador de A, leitor de A, quem não tem vínculo e token de serviço de A, a organização B responde `403`/`404` e **exatamente** o que uma organização inexistente responde (status, membros do Problem, cabeçalhos relevantes, tempo grosseiro); recursos reais da B (ativo, site, usuário) pelo caminho da A respondem como id inexistente e ficam intactos; administração da instalação fechada a membros; sessão alheia não é revogada. O comparador é provado contra vazamentos plantados. O token de serviço usa limitador folgado só na suíte (como `service_accounts.rs`).

Limite conhecido: o corpo das operações com corpo é bem formado e sem sentido; 32 identificadores de recurso usam só id aleatório. `an_empty_body_on_an_alien_organization_is_a_404_not_a_400` documenta o achado F1 e está `#[ignore]` até a correção.

## Fuzz (`fuzz_inputs.rs`)

Semente fixa, gerador próprio, sem crate nova, cada alvo numa thread com prazo (laço vira falha) e saída limitada. Alvos: negociação Telnet IAC (aleatório, independência do corte, fluxos gigantes, subnegociação sem fim, inundação), `AgentFrame`/`ServerFrame` (mutação, tamanhos mentirosos, 1.000.000 de grupos aninhados, UTF-8 inválido, 8 MiB de ruído), pacote de operação, autorização de terminal e envelope de escrita com **assinatura válida sobre lixo** (a verificação não protege o decodificador atrás dela) e com assinatura adulterada, modelo JSON (aninhamento de 1.000.000, string de 32 MiB, 300 mil chaves, UTF-8 inválido, 64 MiB de ruído) e BER/SNMP (comprimentos gigantes, aninhamento). BER e coletor já tinham suíte própria (`collector_snmp_fuzz.rs`, `collector_fuzz.rs`, `device-model/tests/fuzz.rs`).

## Varredura de segredos (`secret_scan.py`)

`git ls-files` (+ `--extra` para pastas construídas), arquivos compactados de um nível, binários como bytes. Regras: PEM de chave privada (com corpo, para o hash da allowlist ser exato), `APP_KEY=base64:`, URL com senha, `tsa_` + hex, JWT, chave AWS, token GitHub/Slack. A allowlist é por (caminho, regra, 16 hex do SHA-256 do trecho) com motivo; entrada obsoleta também falha. `selftest` planta cada defeito e prova que a regra o acusa e que o limpo passa.

## Dívidas e decisões

F1 a F8 do relatório. Decisões do Gerente: atualização de Symfony, `sqlx`/`libsqlite3-sys` e `russh` (dependências); correção de F1 nos handlers; política de `TRUSTED_PROXIES` e dos cabeçalhos extras; escopo de `GET /instance`. Não executado: varredura de artefatos construídos (pacotes `.deb`, imagens OCI) e execução do navegador contra os cabeçalhos.
