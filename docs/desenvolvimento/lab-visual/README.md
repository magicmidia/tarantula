# Laboratório visual local descartável

Autorizado por DEC-099 para o fechamento visual da OND-01: renderizar a WEB do Tarântula contra um SERVER real e um PostgreSQL descartável, com **dados 100% sintéticos**. Não é homologação, não substitui a matriz de plataformas e nunca toca rede, ativos ou serviços reais.

## O que sobe

| Componente | Endereço (só loopback) | Observação |
|---|---|---|
| PostgreSQL 18.6 (Podman, imagem local `docker.io/library/postgres:18.6`) | `127.0.0.1:15433` | contêiner e volume `tarantula-ond01-visual-*` com rótulo `tarantula.lab=ond01-visual`; o SERVER conecta com `lab_app`, login sem superusuário e sem `BYPASSRLS`, membro apenas de `tarantula_runtime` (`SET ROLE tarantula_runtime`, como em produção); o console de recuperação usa o login `lab_recovery` (`NOSUPERUSER NOBYPASSRLS NOCREATEROLE`, membro só de `tarantula_recovery`, sem registro de parâmetros de SQL); as migrações e o SQL do seed rodam como `tarantula_owner` (dono do banco e do schema `tarantula`, `NOSUPERUSER NOBYPASSRLS NOCREATEROLE`), de modo que a RLS forçada também vale para o dono. `lab_owner` (superusuário do contêiner) só cria os papéis e o banco em `up.ps1`; o SERVER recusa subir se o login for superusuário, BYPASSRLS ou membro do dono |
| SERVER Rust (`tarantula-server serve`, release) | `http://127.0.0.1:18080` | gRPC/mTLS de AGENT desativado; lista de senhas assinada com chave Ed25519 descartável (a privada é destruída após assinar) |
| WEB Laravel (`php -S`, PHP do Laragon) | `http://127.0.0.1:18100` | usa variáveis de ambiente; **não lê nem altera** `Tarantula-WEB\.env`. Sessões/cache num SQLite próprio em `.local\lab\data\web.sqlite` |

A WEB usa 18100 porque 18000 costuma estar ocupada por `artisan serve` de outras sessões. As portas são fixadas na primeira execução (`-PgPort`, `-ServerPort`, `-WebPort` só valem nela). Se uma porta estiver ocupada, `up.ps1` aborta antes de criar o serviço.

## Dados sintéticos criados

- 1 administrador global, 2 organizações (`Alfa Telecom (sintético)`, `Beta Redes (sintético)`).
- Usuários (`lab.*`) nos quatro papéis: `admin` (global), `orgadmin` (admin da Alfa, leitor na Beta), `operador` (operador nas duas), `leitor` (leitor na Alfa); mais `orgadmin-b` (admin da Beta), `suspenso` (conta suspensa) e `exmembro` (vínculo revogado).
- 13 ativos (8 Alfa, 5 Beta; faixas RFC 5737 e domínios `.test`) cobrindo os cinco estados administrativos e os seis observados (`unknown`, `reachable`, `unreachable`, `degraded`, `auth_failed`, `collection_failed`).
- 3 AGENTs sintéticos (ids/fingerprints inventados; **sem certificado real**) e 2 agendas de status TCP na Alfa. O estado observado dos ativos é gravado por SQL direto (em produção viria de eventos do AGENT via mTLS): nenhum AGENT roda, nenhuma sonda é executada.
- A organização Beta não tem agendas (útil para o estado vazio).

Tudo passa pela API do SERVER como administrador global, exceto os dois itens por SQL acima (executados no banco descartável, dentro do contêiner).

## Uso

Na raiz do repositório, PowerShell 5.1:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-visual\up.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File docs\desenvolvimento\lab-visual\down.ps1
```

`up.ps1` é idempotente (reaproveita o que existe; o seed confere antes de criar). Opções: `-Rebuild` recompila SERVER/auxiliar, `-BuildWeb` roda `npm.cmd run build` em `Tarantula-WEB` (por padrão usa `public\build` existente), `-SkipSeed`. Pré-requisitos: máquina Podman ativa (`podman machine start`; o script não a inicia), imagem postgres 18.6 já baixada, Rust/Cargo com cache offline, PHP e Python do Laragon. Primeira execução compila o SERVER em release (alguns minutos).

`down.ps1` encerra WEB e SERVER (só se o PID for do processo esperado), remove **apenas** contêineres/volumes com prefixo `tarantula-ond01-visual-` (contêineres exigem também o rótulo) e apaga `.local\lab`, preservando `target` e `bin` (compilação); `-Purge` apaga tudo.

## Estado, segredos e automação (`.local\lab`, ignorado pelo Git)

- `lab.json`: portas, senhas do banco, `TARANTULA_TOTP_KEY`, `APP_KEY`, chave pública da lista, e usuário/senha/segredo TOTP de cada usuário. Gerado uma vez com `secrets`; nada disso é versionado ou impresso.
- `totp.cmd <papel|usuário>` (ou `python -X utf8 docs\desenvolvimento\lab-visual\totp.py <papel>`): imprime o código TOTP atual. O SERVER recusa reutilizar um passo (30 s) já consumido: no máximo um login por usuário por janela.
- `auth-state.cmd [papéis…]` (ou `auth-state.py`): faz o login real na WEB (POST `/login` com CSRF) e grava `storageState` do Playwright em `.local\lab\auth\<papel>.json` (padrão: `admin orgadmin operador leitor`). Reexecute quando a sessão expirar (15 min de inatividade e 8 h absolutas: o `up.ps1` fixa `SESSION_LIFETIME=15` e `SESSION_ABSOLUTE_LIFETIME=480` na WEB do laboratório, como na DEC-102; a sessão da WEB é cifrada pelo padrão). Uso no Playwright: `storageState: '.local/lab/auth/admin.json'` com `baseURL: 'http://127.0.0.1:18100'`.
- `logs\`: saída de SERVER e WEB; `data\`: SQLite da WEB; `blocklist\`: lista assinada; `bin\`, `target\`: binários.

## Páginas autenticadas

`/organizations`, `/users` (admin global), `/organizations/{id}/members`, `/organizations/{id}/assets`, `/organizations/{id}/status-schedules`, `/organizations/{id}/agent-enrollment-grants`, `/account/password`. Os IDs de organização são UUIDs gerados no seed; obtenha-os em `/organizations` ou pela API.

## Limites

- `lab-helper` (crate Rust fora do workspace do produto) reproduz o bootstrap interativo sem TTY usando as mesmas funções do SERVER (`hash_password`, `encrypt_totp_secret`, lista assinada, `tarantula.bootstrap_finish`, que agora recebe o primeiro material de recuperação). O material sintético é gravado em `.local\lab\recovery-material.txt` (nunca impresso) e serve para exercitar `recover-with-material` com `TARANTULA_RECOVERY_DATABASE_URL` apontando para o login `lab_recovery`. Seu `Cargo.lock` é copiado do workspace raiz e não é versionado.
- O console `bootstrap` interativo do SERVER continua sendo o caminho de produção; o laboratório não o exercita.
- Sem AGENT, sem mTLS, sem sondas: agendas “ativas” no SERVER não indicam execução. Isto é um ambiente de renderização, não evidência de funcionalidade.
- Nada de rede real, descoberta, SSH ou ativos; nenhum segredo é versionado.
