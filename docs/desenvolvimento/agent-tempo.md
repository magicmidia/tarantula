# Tempo confiável do AGENT: âncora, bootstrap e NTS (02-T14)

Código: `Tarantula-AGENT/src/time_anchor.rs` (âncora), `src/nts_time.rs` (fonte NTS), `src/trusted_time.rs` (guarda por processo), `src/spool.rs` (testemunha, migração `0007_time_witness.sql`), `src/key_provider.rs` (`time_anchor_seal_key`), ligação em `src/supervisor.rs`. Testes: `tests/time_anchor.rs`, `tests/nts_time.rs`, unitários de `nts_time.rs`. Decisões: DEC-036, DEC-014, DEC-026; gate G3 (ver "Limites").

## Princípio

Hora confiável **só** nasce de uma amostra autenticada nova (NTS, ou fonte confiável injetada), com intervalo UTC conservador `[earliest, latest]`. Nada lido do disco vira hora: `TrustedTimeGuard` continua começando sem evidência a cada processo e a âncora nunca fabrica `TrustedTime`. Reiniciar a máquina ou o processo, ou regredir o relógio, suspende as operações dependentes de tempo até uma amostra nova; resultados e pendências não são tocados, e nenhum prazo é renovado.

## O que a âncora acrescenta

A âncora impede que o tempo **volte**. Ela guarda `high_earliest_ms` (maior limite inferior já aceito) e recusa amostra com `latest < high_earliest_ms`, inclusive depois de reinício, restauração de VM ou de um relógio local reposto. Sem ela, quem controla a rede e o relógio do host poderia reapresentar um certificado NTS-KE expirado com tempo antigo e fazer o AGENT aceitar credenciais ou autorizações vencidas.

| Estado (`TimeState`) | Significado | Operações dependentes de tempo |
|---|---|---|
| `Untrusted` | nenhuma amostra aceita neste processo, ou a última tem mais de 30 s | suspensas |
| `Trusted` | amostra aceita há ≤ 30 s | liberadas pela janela do escalonador |
| `Regressed(SampleBehindAnchor)` | amostra autenticada atrás da âncora | suspensas |
| `Regressed(SampleAheadOfAnchor)` | amostra autenticada que salta além do tempo decorrido (monotônico) + 500 ppm + tolerância (`[time] ahead_tolerance_seconds`, padrão 300); **rejeitada sem gravar âncora nem testemunha** | suspensas até a próxima amostra plausível |
| `Regressed(AnchorIo)` | falha **transitória** de E/S ao ler o arquivo (não vai para quarentena; cada amostra tenta ler de novo; enquanto não lê, recusa e não grava por cima) | suspensas |
| `Regressed(AnchorRollback)` | arquivo da âncora apagado ou mais antigo que a testemunha do spool | suspensas até amostra ≥ maior instante conhecido |
| `Regressed(AnchorUnreadable)` | arquivo adulterado, truncado, de outra instância ou chave, grande demais, symlink, permissão de grupo/outros, ou testemunha adulterada | suspensas; arquivo ruim vai para `time-anchor.bin.corrupt` |
| `Regressed(WallClockBehind)` | relógio local atrás do último registro (entre execuções) ou recuou > 60 s durante a execução | suspensas; só vale amostra colhida **depois** da detecção |

Recuperação: a próxima amostra autenticada aceita (nova e não regressiva) volta a `Trusted`, regrava o arquivo e a testemunha.

### Amostra adiantada e reposição local (revisão do Sênior, A1)

Uma amostra autenticada **adiantada** fixaria um máximo que o tempo real só alcançaria depois (`SampleBehindAnchor` para todas as seguintes). Dentro de um processo, a âncora lembra o último `latest` aceito e quando foi observado; uma amostra cujo `earliest` passe de `latest_anterior + decorrido_monotônico × (1 + 500 ppm) + tolerância` é rejeitada (`SampleAheadOfAnchor`, log `time_sample_rejected`) sem avançar nada. A **primeira** amostra de um processo (ou depois de reposição) não tem referência e é aceita: a máquina pode ter ficado desligada por semanas.

Se mesmo assim a âncora ficou envenenada (o tempo real é recusado como `SampleBehindAnchor`), a recuperação é local e auditável:

```text
# 1. pare o serviço (a trava de instância é exigida; com o serviço rodando o comando sai com código 8)
tarantula-agent time reset-anchor --config <arquivo.toml>
# 2. inicie o serviço; o estado começa Untrusted até uma amostra nova
```

O comando só opera na máquina (sem rede), apaga `time-anchor.bin`, `time-anchor.bin.corrupt` e a testemunha de **todos** os spools, grava um evento `TARANTULA_AGENT_DIAG_V1` (`kind: time_anchor_reset`, `old_generation`, `old_high_earliest_ms`) em cada organização e **nunca toca em pendências ou recibos**. É idempotente (ordem: DIAG, agendas, testemunhas, arquivos). Quem executa precisa de acesso ao `state_dir` e ao segredo mestre da conta do serviço; o evento DIAG leva o registro ao SERVER na próxima sincronização.

**Cuidado com `next_due` das agendas.** Confirmado por teste (`an_ahead_sample_pushes_next_due_and_the_reset_rewinds_it`): a ocorrência reservada com tempo adiantado avança `next_due_at_unix` para `latest + intervalo` (spool.rs, reserva de ocorrências) e uma nova entrega da mesma revisão pelo SERVER **não** o corrige. O ramo (a) impede isso quando já há amostra aceita no processo; a primeira amostra adiantada ainda pode causar o salto, por isso a reposição devolve a `next_due = 0` as agendas ativas cujo `next_due` chegou ao antigo máximo (vencem uma vez no próximo tempo comprovado, coalescidas em uma execução, DEC-085). Efeito colateral aceito: agendas que apenas rodaram recentemente também executam uma vez a mais.

## Persistência e proteção

- Arquivo `state_dir/time-anchor.bin`: `TAT1 | versão(1) | nonce(12) | AES-256-GCM(geração u64 ‖ high_earliest_ms i64 ‖ wall_ms i64) ‖ tag`. Chave: HKDF do segredo mestre (`tarantula-agent/time-anchor-seal/v1`, distinta das de identidade e organização). AAD: rótulo, versão e `agent_instance_id`. Substituição atômica (`create_new` + `fsync` + `rename` + `fsync` do diretório no Unix).
- **Testemunha**: em cada spool de organização (`time_witness`, uma linha que só cresce, autenticada com a chave da organização) o AGENT guarda a mesma geração e o mesmo maior instante. O arquivo é gravado antes da testemunha, então a testemunha nunca passa do arquivo. Se o arquivo for apagado ou restaurado de uma cópia antiga, a geração dele fica abaixo da testemunha: detecta, repara o maior instante a partir da testemunha e mantém `Regressed(AnchorRollback)` até uma amostra nova ≥ esse instante. **A testemunha só detecta a restauração ACIDENTAL (ou o apagamento) do arquivo isolado.** Quem escreve no `state_dir` restaura arquivo e spools juntos, ou apaga a testemunha, sem ser detectado; a defesa real é o SERVER, que tem relógio próprio (dívida: enviar geração e máximo no hello/heartbeat).
- Gravação limitada: só quando o estado passa a `Trusted` ou o maior instante avança ≥ 60 s; `flush` no desligamento limpo. O atraso do registro persistido é ≤ 60 s (queda abrupta perde no máximo isso, no sentido seguro). Falha de gravação (disco cheio) é sinalizada em `persist_degraded` e em log, sem derrubar a garantia em memória.
- Leitura como em `identity.rs`: abre com `O_NOFOLLOW | O_NONBLOCK` (Unix) / `FILE_FLAG_OPEN_REPARSE_POINT` (Windows) e valida tipo, tamanho e permissão do que foi **aberto**. Erro de E/S que não diz nada sobre o conteúdo (`AnchorIo`) não manda o arquivo para quarentena; só conteúdo, tipo, link ou permissão inválidos mandam.
- Ligação: `NtsTimeSource::with_anchor` passa **toda** amostra pela âncora; escalonador de status e retenção local usam a mesma fonte.
- Reaproveitamento (revisão do Sênior, M1): uma amostra aceita atende outras chamadas por 15 s (constante `EVIDENCE_REUSE`), compartilhada entre organizações, com o limite superior alargado por tempo decorrido + 500 ppm e `observed_at` original (a idade continua contando). N organizações causam uma consulta NTS por janela, não uma por tick por organização.

## NTS (`nts_time.rs`)

- TLS do NTS-KE sempre verificado (`client_config` fixa `with_tls_verification(true)`; teste unitário e teste ponta a ponta com um servidor TLS de laboratório e certificado de emissor desconhecido). Sem relógio válido, a verificação do certificado falha e **não há fallback** para NTP simples nem para o relógio local: o estado fica `Untrusted`. O intervalo da amostra ainda precisa caber na validade do certificado.
- Rotação de material: qualquer falha de consulta marca a sessão como obsoleta e a próxima amostra refaz o NTS-KE (antes, uma rotação de chaves/cookies no servidor deixava o AGENT preso até reiniciar, pois o cliente só reconectava com poucos cookies). Poucos cookies continuam forçando reconexão.
- O atraso de ida e volta usa o maior entre o medido pelo cliente NTS (relógio local) e o tempo monotônico decorrido; um ajuste do relógio durante a consulta não estreita o intervalo.
- Windows: `rkik-nts` usa tokio + rustls com as raízes do sistema (`rustls-native-certs`/schannel) e não tem código específico de plataforma; nenhuma crate nova foi necessária. Provado no Windows 11 com os mesmos testes do Linux (inclusive TLS recusando emissor desconhecido). A hora de validação TLS é o relógio local; ver bootstrap.

## Bootstrap (limite assumido)

RFC 8915 §8.5: com o relógio local muito errado, o NTS-KE não valida o certificado. A implementação não desliga a validação nem promove hora salva. Requisito de implantação: o relógio do host deve estar dentro da validade do certificado do servidor NTS na partida (RTC/serviço de tempo do SO; verificado por `doctor`, 06-T6). Fora disso o AGENT permanece `Untrusted`/`Regressed`, registra `time_sample_rejected`/falha de NTS e retoma sozinho quando o relógio for corrigido. A âncora não pode fornecer a hora de validação do TLS porque `rkik-nts` usa o relógio do sistema internamente (mudar isso exigiria fork/crate nova: não feito).

## Provas

Executado (Windows 11): todos os testes novos; processo filho morto com `abort` e reaberto; relógio injetado (`WallClock`); amostras injetadas; `openssl s_server` em loopback.
Não executado: libfaketime e relógio do SO realmente regredido, reboot de VM/host, Windows Server, NTS contra servidor real (sem rede), `chronyd` sintético da prova T7 (não estava ativo), rotação real de chaves/cookies no servidor NTS (provada apenas com troca injetada), restauração consistente de todo o `state_dir` (não detectável localmente).

## Limites conhecidos

- Sem testemunha (nenhuma organização com spool), apagar o arquivo equivale a primeira execução.
- Restaurar `state_dir` inteiro (âncora + spools) para uma cópia antiga consistente não é detectado; defesa proposta: enviar `generation`/`high_earliest_ms` ao SERVER (mudança de protocolo, fora do escopo).
- A primeira amostra de um processo não pode ser limitada (sem referência monotônica entre execuções); se estava adiantada, a saída é `time reset-anchor`.
- Windows: ler um diretório no lugar do arquivo da âncora aparece como falha transitória de E/S (`AnchorIo`), não como conteúdo inválido.

## Dívida registrada (não feita nesta entrega)

- Extrapolação monotônica da hora confiável dentro do processo (operar durante quedas curtas da fonte NTS além dos 30 s de idade máxima da evidência).
- Enviar `generation`/`high_earliest_ms`/estado de tempo ao SERVER (campos novos em hello/heartbeat; mudança de protocolo, gate G1, decisão do Gerente). É também a única defesa contra restauração consistente do `state_dir`.
- Flake observado em `instance_lock::tests::second_holder_is_refused_until_the_first_is_dropped` no Linux sob testes paralelos (hipótese: corrida fork/exec com flock); passa isolado.
- Bootstrap com a hora da âncora na validação TLS do NTS-KE (exige fork ou crate nova do cliente NTS).
- Relatório de dependências da trilha (P-01): `libc =0.2.190` (apenas `cfg(unix)`, já no `Cargo.lock`, MIT OR Apache-2.0, mantida pelo projeto Rust, sem transitivas novas) e a feature `Win32_Storage_FileSystem` de `windows-sys =0.61.2` (já dependência; MIT OR Apache-2.0). Nenhuma crate de criptografia ou rede nova.
