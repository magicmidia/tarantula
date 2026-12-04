# Guia de autoria de modelos de equipamento

Parte de [docs/operacao](README.md). Um **modelo** é um documento JSON (`tarantula.model/v1`) que diz ao AGENT **como** falar com uma família de equipamentos por SSH, Telnet, REST ou SNMP: como detectar, como entrar, quais comandos rodar, como extrair fatos, como redigir segredos. O contrato completo é `docs/arquitetura/ond03/03-T3-modelos.md`; este guia é o caminho do autor. O crate compartilhado é `tarantula-device-model` (SERVER valida e publica, AGENT executa o mesmo documento pelo mesmo código).

## O que um modelo NÃO pode fazer (DEC-017)

- **Não é código.** Não há script geral, plugin nativo carregado em execução nem biblioteca dinâmica. O que o esquema não expressa exige um **conector Rust compilado** (decisão nova do responsável), não um campo novo.
- Não faz requisição a URL que vem do conteúdo coletado: `request.path` é relativo e precisa começar por um `allowed_path_prefixes` declarado (só `GET`).
- Não carrega segredo: credenciais entram só por `{{username}}`, `{{password}}` e `{{enable_secret}}`, e o passo que as usa precisa de `"secret": true` (o motor não registra nem ecoa esse envio).
- Não executa comando com caractere de controle, quebra de linha, ESC, direção de texto ou largura zero. `|`, `;`, `>` são **texto comum** (o comando vai à sessão do equipamento, não a um shell local).
- Não declara maturidade `validated_*`: compatibilidade sem evidência não existe (veja [Maturidade e evidência](#maturidade-e-evidência)).
- Não tem expressão regular com retrocesso (lookaround e backreference são recusados), nem casamento vazio, nem programa compilado acima dos tetos do crate (`Tarantula-SERVER/crates/device-model/src/limits.rs`).
- Não herda maturidade e não remove uma redação herdada (só a sobrescreve).
- A **escrita** em equipamento (restauração, correção) só existe para uma `action` que declara `error_patterns` **e** `prompt`; sem os dois o SERVER bloqueia a prévia e o AGENT recusa. No catálogo só `cisco.ios` e `cisco.ios.telnet` declaram escrita (a ação `set_vlan`), provada em simulador contra a persona de escrita `cisco-ios-write` (E3, rótulo `lab`; ver `lab_write_t15.rs`); os demais só leem. Acrescentar uma ação de escrita a um modelo do catálogo exige persona de escrita que a prove e a linha correspondente em `APPROVED_WRITES` de `crates/device-model/tests/catalog.rs`.

## Esquema e versionamento

| Item | Regra |
|---|---|
| `schema` | exatamente `tarantula.model/v1`; outra versão é recusada antes de qualquer outra leitura |
| `id` | `[a-z0-9][a-z0-9._-]{0,62}` |
| Chave desconhecida, chave repetida | recusadas (falha fechada: um modelo inteiro é recusado, nunca "lido no que dá") |
| Herança (`extends`) | resolvida **na publicação**; o modelo publicado é plano e imutável; ciclo, cadeia acima do limite ou base ausente são recusados |
| Identidade de uma versão | SHA-256 dos bytes canônicos (UTF-8, chaves em ordem, sem espaços, só inteiros); a ordem das chaves e os espaços do arquivo de autoria **não** mudam o hash |
| Versão | o registro atribui `1, 2, ...` por `id` quando os bytes mudam; mesmo hash = idempotente; **nada é sobrescrito nem excluído** |
| Esquema JSON | `Tarantula-SERVER/protocol/schemas/device-model.v1.schema.json` descreve a **forma**; as regras de conteúdo são do validador |

Partes do documento: `identity`, `detection`, `transports`, `session_init`, `flows` (passos `send`, `expect`, `capture`, `request`, `snmp_get`, `snmp_walk`), `facts` (extração por regex, ponteiro JSON ou OID), `normalization`, `sanitization`, `actions`, `capabilities`, `limits`, `fixtures` e `maturity`. Referência de cada campo, tetos e códigos de defeito: `docs/arquitetura/ond03/03-T3-modelos.md`, seções 1.3 a 1.12.

## Exemplo mínimo (sanitizado e fictício)

Equipamento inexistente (`Example`), coleta só de leitura por SSH. Foi **executado** contra o validador do binário (resultado na seção seguinte).

```json
{
  "schema": "tarantula.model/v1",
  "id": "example.minimal",
  "title": "Exemplo minimo (equipamento ficticio, nao e um fabricante real)",
  "identity": {
    "vendor": "Example",
    "platform": "ExampleOS",
    "family": "example-switch",
    "firmware": [{ "min": "1.0", "max": "2.9" }]
  },
  "transports": [{ "kind": "ssh", "port": 22 }],
  "flows": {
    "running_config": {
      "transport": "ssh",
      "capability": "config.collect",
      "steps": [
        { "op": "send", "text": "show running-config" },
        { "op": "capture", "name": "config", "until": "[A-Za-z0-9_-]+# ?$" }
      ]
    }
  },
  "sanitization": {
    "enable_secret": {
      "pattern": "^(enable secret \\d+ ).+$",
      "replacement": "${1}<redacted>"
    }
  },
  "capabilities": ["config.collect"],
  "maturity": { "ssh": "in_development" }
}
```

Um exemplo maior (SSH e SNMP, `session_init`, fatos, normalização, ação de escrita com parâmetros tipados) está em `Tarantula-SERVER/models/examples/cli-minimal.json`; os modelos reais do catálogo inicial estão em `Tarantula-SERVER/models/catalog/`.

## Validar pela linha de comando

A validação **não usa banco nem rede** e é o primeiro passo de todo autor. Resultado literal do binário em 13/11/2026 para o exemplo acima (`tarantula-server models validate min.json`):

```text
valido: example.minimal sha256 476b33ae9b5f4cb1120008d729016773cc22b9a012544076deebd46d11fb8c1f (654 bytes canonicos)
```

E para um arquivo com um comando que embute quebra de linha e uma maturidade `validated_simulator` declarada (saída 1, o modelo é recusado inteiro, cada defeito por caminho do campo):

```text
Tarantula SERVER stopped: model is invalid:
  flows.running_config.steps[0].text: command_control_character
  maturity.ssh: validated_requires_registry_evidence
```

Comandos de autoria (`tarantula-server models`, no host do SERVER, papel de console, como `pki`; sem rede):

```bash
tarantula-server models validate meu-modelo.json
tarantula-server models validate meu-modelo.json --lib Tarantula-SERVER/models/catalog
tarantula-server models publish meu-modelo.json
tarantula-server models list --json
```

- `validate ARQ [--lib DIR]`: lê, valida, resolve a herança (`--lib` aponta a pasta dos modelos-base de autoria) e imprime `id`, hash e tamanho canônico. **Sem banco.**
- `publish ARQ`: resolve `extends` pelas últimas versões do registro, valida de novo e publica; imprime `publicado` ou `ja publicado (sem alteracao)`. **Exige banco** (`TARANTULA_RECOVERY_DATABASE_URL`, o login do console; o guarda recusa login superusuário, dono do schema ou sem a pertença a `tarantula_recovery`).
- `list [--json]`: todas as versões por (`id`, versão).
- Leitura pela API e pela CLI cliente: `tarantula models list` e `tarantula models get` (qualquer conta autenticada). **Não existe escrita de modelos pela API nem pela WEB**: publicar é ato do console.
- `attach-evidence` e `set-maturity`: próxima seção.

Para validar o catálogo e o que o crate prova sem laboratório (comandos do desenvolvedor, não do operador):

```bash
cargo test -p tarantula-device-model --offline --test catalog
cargo test -p tarantula-device-model --offline
```

## Maturidade e evidência

Estados por entrada (`<transporte>` ou `<transporte>/<capacidade>`): `required`, `in_development`, `validated_simulator`, `validated_device`, `known_failure`, `not_applicable`.

- No **documento** só valem `required`, `in_development`, `known_failure` e `not_applicable`. Declarar `validated_*` é recusado (`validated_requires_registry_evidence`).
- No **registro**, `validated_simulator` exige uma **evidência** `simulator` com resultado `passed` para o mesmo modelo e a mesma entrada; `validated_device` exige uma evidência `device` (equipamento físico). Evidência `failed`, de outra entrada, de outro modelo ou do outro tipo é recusada por gatilho do banco. Reduzir o estado não exige evidência.
- Evidência é **somente anexação** e traz persona (texto), `image_digest` (SHA-256 da imagem do simulador; obrigatório para `simulator`, proibido para `device`), `result_sha256` (hash do registro sanitizado da execução) e `outcome`.
- **Retirar um modelo é marcar `known_failure`** nas entradas afetadas (`set-maturity`): não há exclusão nem versão "retirada"; histórico e evidências ficam.
- Anexar evidência **não** muda a maturidade: `set-maturity` é um passo separado e auditado.

```bash
tarantula-server models attach-evidence HASH --entry ssh/config.collect --kind simulator --persona ssh-cisco-ios --image-digest HEX64 --result HEX64 --outcome passed
tarantula-server models set-maturity HASH --entry ssh/config.collect --state validated_simulator --evidence-id 1
```

(`HEX64` = 64 hexadecimais minúsculos; o resultado do runner traz os valores exatos e o comando sugerido de cada entrada elegível.)

## Como a cobertura é registrada (DEC-016: requisito não é compatibilidade)

1. O modelo entra no catálogo (`Tarantula-SERVER/models/catalog/`) com maturidade `in_development` e o hash fica fixado em `Tarantula-SERVER/models/catalog.sha256`; o teste do catálogo falha se o hash mudar sem regravar o golden.
2. O runner de laboratório `docs/desenvolvimento/lab-sim/run_model_evidence.py` (ferramenta de laboratório, não coletor de produto) exercita o motor do AGENT contra as **personas sintéticas** e grava `docs/desenvolvimento/lab-sim/evidence/<UTC>-catalogo.json`, com persona, ID da imagem do contêiner, hashes das saídas e o resultado. Rótulos possíveis: `executado_em_simulador_E3`, `falhou` e `nao_homologado`; **nunca "compatível"**.
3. O runner **lista** (sem executar) os comandos `attach-evidence` das entradas elegíveis. Anexar a evidência e mudar a maturidade são atos do operador no registro. O resultado vigente fica em `Tarantula-SERVER/models/maturity.json` (entrada, persona, hash do modelo e do resultado); `cargo test -p tarantula-device-model --test catalog` rederiva o conjunto do relatório de evidência e falha se o arquivo promover entrada que o laboratório não exercitou por inteiro, ou se o hash do modelo mudar (refazer a evidência). O arquivo é dado: não aplica nada ao banco sozinho. Quem o aplica é `tarantula-server models apply-maturity Tarantula-SERVER/models/maturity.json` (console, login de recuperação): idempotente, uma transação por entrada, só aplica a entrada que o **relatório de evidência** nomeado em `evidence_report` lista com a mesma persona e o mesmo resultado, só promove `required`/`in_development` a `validated_simulator` (nunca rebaixa nem sobrescreve `known_failure`, `not_applicable` ou `validated_device`, que o operador decidiu), reaproveita a evidência idêntica de uma execução interrompida e deixa a auditoria de `set-maturity`/`attach-evidence` (`model.evidence_attached`, `model.maturity_changed`). Relata uma linha por entrada (`promovida`, `ja_validada`, `mantida`, `nao_declarada`, `sem_evidencia`, `erro`) e o resumo; sai com código 1 se alguma entrada não foi aplicada (modelo não publicado com aquele hash, evidência ausente). Manifesto fora do formato (estado diferente de `validated_simulator`, SNMP, hash inválido, campo desconhecido, relatório fora da árvore) é recusado inteiro, sem escrever nada. Para **revogar** uma entrada já validada, marque `known_failure` com `set-maturity` (o comando nunca rebaixa nem remove); o manifesto não a promove de novo enquanto o operador a mantiver assim. O relatório precisa atestar também o hash do modelo (`catalogo`) e a imagem do simulador (`imagem.image_id_sha256`) do manifesto, senão a entrada vira `sem_evidencia`; ele é procurado até 3 níveis acima do manifesto, sem passar de uma pasta com `.git`. `tools/dev_full.py` o chama depois de publicar os modelos do laboratório.
4. A matriz de [compatibilidade.md](compatibilidade.md) é **gerada** dessa evidência: um modelo sem execução aparece como E2 ("só o modelo"), nunca como compatível.
5. Simulador não certifica suporte físico (DEC-113): `validated_device` exige evidência de equipamento real, e nenhuma ferramenta desta versão produz essa evidência.

Limites da evidência atual, que valem para quem escreve um modelo novo: as fixtures das personas são sintéticas e **não** foram conferidas contra a documentação oficial dos fabricantes; as expressões de fatos seguem o formato das fixtures e podem não valer num equipamento real (o resultado seria `missing_facts`, não erro); e a lista de redação de segredos é de melhor esforço, porque o motor não detecta um segredo que o modelo não conhece.
