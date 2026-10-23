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
| `Regressed(AnchorRollback)` | arquivo da âncora apagado ou mais antigo que a testemunha do spool | suspensas até amostra ≥ maior instante conhecido |
| `Regressed(AnchorUnreadable)` | arquivo adulterado, truncado, de outra instância ou chave, grande demais, symlink, permissão de grupo/outros, ou testemunha adulterada | suspensas; arquivo ruim vai para `time-anchor.bin.corrupt` |
| `Regressed(WallClockBehind)` | relógio local atrás do último registro (entre execuções) ou recuou > 60 s durante a execução | suspensas; só vale amostra colhida **depois** da detecção |

Recuperação: a próxima amostra autenticada aceita (nova e não regressiva) volta a `Trusted`, regrava o arquivo e a testemunha. Se o tempo "adiantou" por erro de uma fonte, o estado `SampleBehindAnchor` persiste até o tempo real alcançar o registro; não existe comando de reposição (ver pergunta no relatório).

## Persistência e proteção

- Arquivo `state_dir/time-anchor.bin`: `TAT1 | versão(1) | nonce(12) | AES-256-GCM(geração u64 ‖ high_earliest_ms i64 ‖ wall_ms i64) ‖ tag`. Chave: HKDF do segredo mestre (`tarantula-agent/time-anchor-seal/v1`, distinta das de identidade e organização). AAD: rótulo, versão e `agent_instance_id`. Substituição atômica (`create_new` + `fsync` + `rename` + `fsync` do diretório no Unix).
- **Testemunha**: em cada spool de organização (`time_witness`, uma linha que só cresce, autenticada com a chave da organização) o AGENT guarda a mesma geração e o mesmo maior instante. O arquivo é gravado antes da testemunha, então a testemunha nunca passa do arquivo. Se o arquivo for apagado ou restaurado de uma cópia antiga, a geração dele fica abaixo da testemunha: detecta, repara o maior instante a partir da testemunha e mantém `Regressed(AnchorRollback)` até uma amostra nova ≥ esse instante.
- Gravação limitada: só quando o estado passa a `Trusted` ou o maior instante avança ≥ 60 s; `flush` no desligamento limpo. O atraso do registro persistido é ≤ 60 s (queda abrupta perde no máximo isso, no sentido seguro). Falha de gravação (disco cheio) é sinalizada em `persist_degraded` e em log, sem derrubar a garantia em memória.
- Ligação: `NtsTimeSource::with_anchor` passa **toda** amostra pela âncora; escalonador de status e retenção local usam a mesma fonte.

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
- Um erro de fonte que adianta o tempo trava `SampleBehindAnchor` até o tempo real alcançá-lo.
- Leituras do arquivo não comparam `dev/ino` entre `lstat` e `open` (diferente de `identity.rs`); AEAD limita o dano a negação de serviço.
