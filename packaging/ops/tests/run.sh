#!/bin/bash
# shellcheck disable=SC2015,SC1091 # `A && B || C` com B que não falha; o ops-lib.sh é lido do caminho em tempo de execução
# Testes do comando `tarantula` e do `tarantula-setup` (packaging/ops). Asserções em bash puro (sem bats: o repositório não o usa).
# Rodam SÓ em contêiner descartável, como root (cria grupos de teste e usa uma raiz falsa em /tmp com `systemctl`, `journalctl` e `dpkg-query`
# de mentira). Variáveis: OPS_DIR (pasta dos scripts; padrão: a pasta acima), VARIAVEIS_SRC (variaveis.json), GRUPO (só um grupo de testes).
# Cada teste de RECUSA tem um irmão que ACEITA no mesmo cenário (controle positivo): senão ele passaria por erro de montagem.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OPS_DIR=${OPS_DIR:-$HERE/..}
GROUP=${GRUPO:-all}
if [ ! -e /run/.containerenv ] && [ ! -e /.dockerenv ]; then echo "recusado: estes testes só rodam em contêiner descartável" >&2; exit 77; fi
[ "$(id -u)" -eq 0 ] || { echo "precisa de root dentro do contêiner" >&2; exit 77; }

T=$(mktemp -d)
R=$T/root
FAKE=$T/fake
trap 'kill $(cat "$T"/pids 2>/dev/null) 2>/dev/null; rm -rf "$T"; for g in tarantula-server tarantula-web; do [ -e "$T.made.$g" ] && groupdel "$g" 2>/dev/null; rm -f "$T.made.$g"; done; [ -e "$T.made.user" ] && userdel tarantula-server 2>/dev/null; rm -f "$T.made.user"' EXIT
PASS=0 FAILN=0 SKIP=0

ok() { PASS=$((PASS + 1)); }
bad() { FAILN=$((FAILN + 1)); echo "FALHOU: $1"; [ -z "${2:-}" ] || printf '    %s\n' "$2" | head -n 6; }
skip() { SKIP=$((SKIP + 1)); echo "PULADO: $1"; }
in_group() { [ "$GROUP" = all ] || [ "$GROUP" = "$1" ]; }
eq() { [ "$2" = "$3" ] && ok || bad "$1 (esperado '$2', obteve '$3')" "$OUT"; }
has() { case $OUT in *"$2"*) ok ;; *) bad "$1 (faltou: $2)" "$OUT" ;; esac; }
hasnt() { case $OUT in *"$2"*) bad "$1 (apareceu: $2)" "$OUT" ;; *) ok ;; esac; }

chmod 0755 "$T"
for g in tarantula-server tarantula-web; do
    getent group "$g" >/dev/null || { groupadd --system "$g"; : >"$T.made.$g"; }
done
getent passwd tarantula-server >/dev/null || { useradd --system --no-create-home -g tarantula-server -s /usr/sbin/nologin tarantula-server; : >"$T.made.user"; }

reset_root() {
    rm -rf "$R" "$FAKE"
    mkdir -p "$R/etc/tarantula-server/secrets" "$R/etc/tarantula-web" "$R/usr/lib/systemd/system" "$R/usr/lib/tarantula-server" "$R/usr/bin" \
        "$R/etc/nginx/sites-available" "$R/etc/nginx/sites-enabled" "$R/var/lib/tarantula-server" "$R/usr/share/tarantula-server" "$R/var/log" "$R/etc" \
        "$FAKE/bin" "$FAKE/state" "$FAKE/enabled"
    : >"$R/.tarantula-test-root"
    printf 'ID=ubuntu\nVERSION_ID="26.04"\nPRETTY_NAME="Ubuntu 26.04 LTS"\n' >"$R/etc/os-release"
    local pk=$HERE/../../deb
    cp "$pk/server/tarantula-server.service" "$R/usr/lib/systemd/system/"
    cp "$pk/server/server.env" "$R/etc/tarantula-server/server.env"
    cp "$pk/web/web.env" "$R/etc/tarantula-web/web.env"
    cp "$pk/web/tarantula-web.nginx" "$R/etc/nginx/sites-available/tarantula-web"
    cp "$HERE/../../common/entrypoint.sh" "$R/usr/lib/tarantula-server/entrypoint.sh"
    [ -r "${VARIAVEIS_SRC:-}" ] && cp "$VARIAVEIS_SRC" "$R/usr/share/tarantula-server/variaveis.json"
    printf '#!/bin/sh\nexit 0\n' >"$R/usr/bin/tarantula-server"
    chmod 0755 "$R/usr/bin/tarantula-server" "$R/usr/lib/tarantula-server/entrypoint.sh"
    chown root:tarantula-server "$R/etc/tarantula-server" "$R/etc/tarantula-server/secrets"
    chmod 0750 "$R/etc/tarantula-server" "$R/etc/tarantula-server/secrets"
    chown tarantula-server:tarantula-server "$R/var/lib/tarantula-server"
    chmod 0750 "$R/var/lib/tarantula-server"
    chown root:tarantula-web "$R/etc/tarantula-web/web.env"
    chmod 0640 "$R/etc/tarantula-web/web.env"
    : >"$FAKE/calls"
    : >"$FAKE/mode_server"
    : >"$FAKE/mode_web"
    echo ok >"$FAKE/mode_server"
    echo ok >"$FAKE/mode_web"
    # ---- binários de mentira
    cat >"$FAKE/bin/systemctl" <<'EOF'
#!/bin/sh
echo "$*" >> "$FAKE/calls"
verb=""
for a in "$@"; do case $a in -*) ;; *) [ -n "$verb" ] || verb=$a ;; esac; done
for last; do :; done
unit=${last%.service}
case $verb in
    is-active) if [ -e "$FAKE/state/$unit" ]; then echo active; exit 0; fi; echo inactive; exit 3 ;;
    is-enabled) if [ -e "$FAKE/enabled/$unit" ]; then echo enabled; exit 0; fi; echo disabled; exit 1 ;;
    start | restart) : > "$FAKE/state/$unit" ;;
    stop) rm -f "$FAKE/state/$unit" ;;
    enable) : > "$FAKE/enabled/$unit" ;;
    disable) rm -f "$FAKE/enabled/$unit" ;;
    show)
        case " $* " in
            *LoadState*) case $unit in postgresql | nats-server | tarantula-server | tarantula-web | tarantula-agent | nginx) echo loaded ;; *) echo not-found ;; esac ;;
            *CanReload*) echo yes ;;
            *ActiveEnterTimestamp*) echo "Wed 2026-11-18 10:00:00 UTC" ;;
        esac ;;
esac
exit 0
EOF
    cat >"$FAKE/bin/journalctl" <<'EOF'
#!/bin/sh
echo "$*" >> "$FAKE/jargs"
planted=SENHA-PLANTADA-123
echo "2026-11-18T10:00:00+00:00 h tarantula-server[1]: conectou postgres://tarantula_app:${planted}@127.0.0.1:5432/tarantula"
echo "2026-11-18T10:00:01+00:00 h tarantula-server[1]: Authorization: Bearer TOKEN-PLANTADO-ABC"
echo "2026-11-18T10:00:02+00:00 h tarantula-server[1]: chave 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef usada"
echo "2026-11-18T10:00:03+00:00 h tarantula-server[1]: password=SEGREDO-PLANTADO-XYZ ok"
echo '2026-11-18T10:00:04+00:00 h tarantula-server[1]: {"password":"JSON-SEGREDO-1","user":"x"}'
echo '2026-11-18T10:00:05+00:00 h tarantula-server[1]: cache redis://:RDS-PW-2@cache:6379 e nats://NATS-TOK-3@127.0.0.1:4222'
echo '2026-11-18T10:00:06+00:00 h tarantula-server[1]: password="com espaco 4" fim' 
EOF
    cat >"$FAKE/bin/dpkg-query" <<'EOF'
#!/bin/sh
case "$*" in
    *Status*) echo "install ok installed" ;;
    *Version*) echo "0.1.0-1" ;;
esac
exit 0
EOF
    cat >"$FAKE/bin/pg_isready" <<'EOF'
#!/bin/sh
exit 0
EOF
    cp "$FAKE/bin/pg_isready" "$FAKE/bin/nginx"
    cat >"$R/usr/bin/tarantula" <<'EOF'
#!/bin/sh
echo "$*" >> "$FAKE/cli_calls"
case "$*" in
    "maintenance get --output json") echo '{"schema":"x","status":200,"data":{"enabled":false},"etag":"W/\"7\""}' ;;
esac
exit 0
EOF
    : >"$FAKE/roles"
    cat >"$FAKE/bin/runuser" <<'EOF'
#!/bin/sh
# runuser de teste: para `postgres` (que não existe no contêiner) só executa o comando; para os demais usa o runuser de verdade.
if [ "$1" = -u ] && [ "$2" = postgres ]; then shift 3; exec "$@"; fi
exec /usr/sbin/runuser "$@"
EOF
    cat >"$FAKE/bin/psql" <<'EOF'
#!/bin/sh
# psql de mentira: papéis existentes em $FAKE/roles; guarda o SQL de escrita em $FAKE/sql_log (com as senhas: é só o contêiner de teste).
sql=$(cat)
case $sql in
    "SELECT 1 FROM pg_roles"*) role=${sql#*rolname=\'}; role=${role%%\'*}; if grep -qx "$role" "$FAKE/roles" 2>/dev/null; then echo 1; fi ;;
    SHOW*) case $sql in *log_statement*) echo none ;; *log_min_duration*) echo -1 ;; *) echo 0 ;; esac ;;
    *) printf '%s\n' "$sql" >>"$FAKE/sql_log"; if [ -e "$FAKE/psql_fail" ]; then exit 3; fi ;;
esac
EOF
    cat >"$FAKE/bin/dpkg-deb" <<'EOF'
#!/bin/sh
# dpkg-deb -f <arquivo> <campo>
b=$(basename "$2")
case $3 in Version) echo 0.2.0-1 ;; Package) echo "${b%%_*}" ;; Architecture) echo amd64 ;; esac
EOF
    cat >"$FAKE/bin/apt-get" <<'EOF'
#!/bin/sh
echo "$*" >>"$FAKE/apt_calls"
exit 0
EOF
    : >"$FAKE/sql_log"
    : >"$FAKE/apt_calls"
    chmod 0755 "$FAKE"/bin/* "$R/usr/bin/tarantula"
    : >"$FAKE/cli_calls"
}

# env_server <linhas...>: substitui server.env por uma configuração mínima válida + as linhas dadas.
base_env() {
    local key
    for key in totp credential package_signing; do
        printf '%s' "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" >"$R/etc/tarantula-server/secrets/${key}_key"
    done
    printf 'postgres://tarantula_app:x@127.0.0.1:5432/t' >"$R/etc/tarantula-server/secrets/database_url"
    chown root:tarantula-server "$R"/etc/tarantula-server/secrets/*
    chmod 0640 "$R"/etc/tarantula-server/secrets/*
    cat >"$R/etc/tarantula-server/server.env" <<EOF
TARANTULA_DATABASE_URL_FILE=/etc/tarantula-server/secrets/database_url
TARANTULA_TOTP_KEY_FILE=$R/etc/tarantula-server/secrets/totp_key
TARANTULA_PASSWORD_BLOCKLIST_PATH=/var/lib/tarantula-server/data/blocklist/passwords.txt
TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY=$(printf 'a%.0s' $(seq 64))
TARANTULA_SERVER_BIND=127.0.0.1:18080
EOF
    sed -i "s#^TARANTULA_DATABASE_URL_FILE=.*#TARANTULA_DATABASE_URL_FILE=$R/etc/tarantula-server/secrets/database_url#" "$R/etc/tarantula-server/server.env"
    printf '%s\n' "$@" >>"$R/etc/tarantula-server/server.env"
    sed -i "s#^APP_KEY=.*#APP_KEY=base64:$(head -c 32 /dev/urandom | base64)#" "$R/etc/tarantula-web/web.env"
}

ops() { # ops <args...> -> OUT (stdout+stderr) e RC
    OUT=$(env PATH="$FAKE/bin:$PATH" FAKE="$FAKE" TARANTULA_TEST_ROOT="$R" NO_COLOR=1 "$OPS_DIR/tarantula" "$@" 2>&1)
    RC=$?
}
setup() {
    OUT=$(env PATH="$FAKE/bin:$PATH" FAKE="$FAKE" TARANTULA_TEST_ROOT="$R" NO_COLOR=1 "$OPS_DIR/tarantula-setup" "$@" 2>&1 </dev/null)
    RC=$?
}
as_nobody() {
    OUT=$(env PATH="$FAKE/bin:$PATH" FAKE="$FAKE" TARANTULA_TEST_ROOT="$R" NO_COLOR=1 runuser -u nobody -- "$OPS_DIR/tarantula" "$@" 2>&1)
    RC=$?
}
chmod -R a+rX "$OPS_DIR" 2>/dev/null
chmod a+x "$OPS_DIR/tarantula" "$OPS_DIR/tarantula-setup" "$OPS_DIR/tarantula-agentctl"

HAVE_PY=0
if python3 -c "import http.server" >/dev/null 2>&1; then
    HAVE_PY=1
    reset_root
    python3 "$HERE/fake_http.py" 18080 "$FAKE/mode_server" &
    echo $! >>"$T/pids"
    python3 "$HERE/fake_http.py" 18081 "$FAKE/mode_web" &
    echo $! >>"$T/pids"
    sleep 1
fi

# ============================================================================ uso e permissões
if in_group uso; then
    reset_root
    ops --help; eq "help sai 0" 0 "$RC"; has "help lista status" "status"
    ops status --bogus; eq "opção desconhecida = 64" 64 "$RC"
    ops status nada; eq "componente desconhecido = 64" 64 "$RC"
    ops web comer; eq "ação desconhecida por componente = 64" 64 "$RC"
    ops logs -n abc; eq "-n não numérico = 64" 64 "$RC"
    ops logs --since '--output=x'; eq "--since com opção embutida = 64" 64 "$RC"
    ops logs --since '1 hour ago' server; eq "--since válido aceito (controle positivo)" 0 "$RC"
    as_nobody stop server; eq "stop sem root = 77" 77 "$RC"
    ops stop server --dry-run; eq "stop --dry-run não exige root (controle positivo)" 0 "$RC"; has "dry-run mostra o comando" "[dry-run] systemctl stop tarantula-server.service"
    eq "dry-run não executou systemctl stop" 0 "$(grep -c '^stop ' "$FAKE/calls")"
    ops maintenance on --password=x; eq "senha em argumento recusada (64)" 64 "$RC"
    ops setup --password hunter2 2>/dev/null; eq "setup recusa senha em argumento (64)" 64 "$RC"
    ops cli status; eq "verbo 'cli' repassa ao cliente da API" 0 "$RC"; has "cli_calls" "" ; eq "cliente recebeu 'status'" status "$(tail -n1 "$FAKE/cli_calls")"
    ops login --foo; eq "verbo desconhecido vai ao cliente" 0 "$RC"; eq "cliente recebeu login" "login --foo" "$(tail -n1 "$FAKE/cli_calls")"
fi

# ============================================================================ ordem de start/stop e php-fpm
if in_group ordem; then
    reset_root
    : >"$FAKE/calls"
    : >"$FAKE/state/nginx"
    ops start all --yes --no-wait; eq "start all sai 0" 0 "$RC"
    order=$(grep '^start ' "$FAKE/calls" | sed 's/start //; s/\.service//' | tr '\n' ' ')
    eq "ordem de subida: postgres -> nats -> server -> web" "postgresql nats-server tarantula-server tarantula-web " "$order"
    : >"$FAKE/calls"
    for u in postgresql nats-server tarantula-server tarantula-web; do : >"$FAKE/state/$u"; done
    ops stop all --yes; eq "stop all sai 0" 0 "$RC"
    order=$(grep '^stop ' "$FAKE/calls" | sed 's/stop //; s/\.service//' | tr '\n' ' ')
    eq "ordem de parada: web -> server -> nats (o postgres NÃO entra em all)" "tarantula-web tarantula-server nats-server " "$order"
    has "diz que o all deixou o postgres de fora" "all não inclui o postgres"
    : >"$FAKE/calls"
    ops restart all --yes --no-wait; eq "restart all sai 0" 0 "$RC"
    eq "restart all não reinicia o postgres" 0 "$(grep -c '^restart postgresql' "$FAKE/calls")"
    : >"$FAKE/calls"
    ops postgres stop --yes </dev/null; eq "postgres stop com --yes e sem terminal = 64 (--yes NÃO basta)" 64 "$RC"
    eq "e não parou" 0 "$(grep -c '^stop postgresql' "$FAKE/calls")"
    ops postgres stop --confirm-postgres </dev/null; eq "postgres stop com --confirm-postgres sai 0 (controle positivo)" 0 "$RC"
    eq "e parou" 1 "$(grep -c '^stop postgresql' "$FAKE/calls")"
    : >"$FAKE/calls"
    : >"$FAKE/state/nginx"
    ops web restart --no-wait; eq "web restart sai 0" 0 "$RC"
    eq "web restart só toca o pool próprio" "restart tarantula-web.service" "$(grep -v 'is-active\|show\|is-enabled\|^nginx' "$FAKE/calls" | tr '\n' '|' | sed 's/|$//')"
    hasnt "php-fpm nunca controlado" "php"
    rm -f "$FAKE/state/nginx"; : >"$FAKE/calls"
    ops web start --no-wait; eq "web start com nginx parado sai 0" 0 "$RC"
    eq "web start inicia o nginx parado (e nunca o reinicia)" "start nginx|start tarantula-web.service" "$(grep -E '^(start|restart|stop) ' "$FAKE/calls" | tr '\n' '|' | sed 's/|$//')"
    if grep -nE 'php[0-9.]*-fpm' "$OPS_DIR/tarantula" | grep -vE '^[0-9]+:[[:space:]]*#|recusado|nunca|php-fpm do (sistema|Ubuntu)' | grep -q 'systemctl'; then bad "o script contém systemctl sobre php-fpm"; else ok; fi
    : >"$FAKE/calls"
    ops postgres restart </dev/null; eq "restart do postgres sem --yes e sem terminal = 64 (não reinicia em silêncio)" 64 "$RC"
    eq "e não chamou restart" 0 "$(grep -c '^restart ' "$FAKE/calls")"
fi

# ============================================================================ status e health (precisam do servidor HTTP de mentira)
if in_group status; then
    if [ "$HAVE_PY" -eq 0 ]; then skip "status/health: sem python3 para o servidor HTTP de mentira"; else
        reset_root
        base_env
        sed -i 's#listen 127.0.0.1:8081#listen 127.0.0.1:18081#' "$R/etc/nginx/sites-available/tarantula-web"
        for u in postgresql nats-server tarantula-server tarantula-web nginx; do : >"$FAKE/state/$u"; done
        echo ok >"$FAKE/mode_server"
        ops status server; eq "status server saudável = 0" 0 "$RC"; has "mostra ready" "ready 200"
        ops status server --json; has "JSON do status" '"component":"server"'
        if command -v python3 >/dev/null; then printf '%s' "$OUT" | python3 -c 'import json,sys; json.load(sys.stdin)' 2>/dev/null && ok || bad "status --json é JSON válido" "$OUT"; fi
        echo maint >"$FAKE/mode_server"
        ops status server; eq "modo manutenção = aviso (1)" 1 "$RC"; has "diz manutenção" "MANUTENÇÃO"
        echo fail >"$FAKE/mode_server"
        ops status server; eq "ready 500 = falha (2)" 2 "$RC"
        echo ok >"$FAKE/mode_server"
        rm -f "$FAKE/state/tarantula-server"
        ops status server; eq "serviço parado = falha (2)" 2 "$RC"
        ops status web; eq "web pronta = 0" 0 "$RC"
        echo fail >"$FAKE/mode_web"
        ops status web; eq "web /up 500 = falha (2)" 2 "$RC"; has "explica APP_KEY/https" "APP_KEY"
        echo ok >"$FAKE/mode_web"
        : >"$FAKE/state/tarantula-server"
        ops health; has "health lista server" "server"
        echo degraded >"$FAKE/mode_server"
        ops health; eq "componente degradado = aviso (1)" 1 "$RC"
        echo ok >"$FAKE/mode_server"
        rm -f "$FAKE/state/tarantula-web"
        ops health; eq "health com a WEB parada = falha (2)" 2 "$RC"
    fi
fi

# ============================================================================ logs: redação de segredos
if in_group logs; then
    reset_root
    OUT=$(env FAKE="$FAKE" sh "$FAKE/bin/journalctl"); has "controle: a fonte TEM os segredos plantados" "SENHA-PLANTADA-123"
    ops logs server -n 20
    eq "logs sai 0" 0 "$RC"
    hasnt "senha da URL redigida" "SENHA-PLANTADA-123"
    hasnt "Bearer redigido" "TOKEN-PLANTADO-ABC"
    hasnt "64 hex redigido" "0123456789abcdef0123456789abcdef"
    hasnt "password= redigido" "SEGREDO-PLANTADO-XYZ"
    hasnt "JSON com senha redigido" "JSON-SEGREDO-1"
    hasnt "redis://:senha@ redigido" "RDS-PW-2"
    hasnt "nats://token@ redigido" "NATS-TOK-3"
    hasnt "senha entre aspas e com espaço redigida" "com espaco 4"
    has "o resto do JSON continua legível" '"user":"x"' 
    has "o resto da linha continua legível" "conectou postgres://tarantula_app:***@127.0.0.1"
    OUT=$(tail -n1 "$FAKE/jargs")
    has "passou -n ao journalctl" "-n 20"
    has "limitou à unidade do SERVER" "-u tarantula-server.service"
fi

# ============================================================================ config show/check
if in_group config; then
    reset_root
    base_env 'TARANTULA_TOTP_KEY=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' 'TARANTULA_PKI_DIR=/x'
    sed -i 's#^APP_KEY=.*#APP_KEY=base64:CHAVE-APP-PLANTADA-0123456789#' "$R/etc/tarantula-web/web.env"
    printf 'SEGREDO-NO-ARQUIVO-DE-SEGREDO' >"$R/etc/tarantula-server/secrets/nats_token"
    ops config show
    eq "config show sai 0" 0 "$RC"
    hasnt "chave TOTP inline mascarada" "aaaaaaaaaaaaaaaaaaaa"
    hasnt "APP_KEY mascarada" "CHAVE-APP-PLANTADA"
    has "APP_KEY aparece como definida" "APP_KEY=(definida)"
    hasnt "arquivos de segredo nunca são lidos" "SEGREDO-NO-ARQUIVO-DE-SEGREDO"
    has "caminhos (não segredo) aparecem" "TARANTULA_TOTP_KEY_FILE="
    grep -q aaaaaaaaaaaaaaaaaaaa "$R/etc/tarantula-server/server.env" && ok || bad "controle: o arquivo TEM o valor plantado"
    ops config check
    eq "config check com segredo inline = 2" 2 "$RC"; has "acusa segredo inline" "SEGREDO inline"
    has "acusa NOME e NOME_FILE juntos" "juntos"
    # um problema por vez, cada um com o seu controle positivo (config limpa => 0 ou aviso)
    reset_root; base_env
    ops config check; [ "$RC" -le 1 ] && ok || bad "config limpa não reprova (controle positivo)" "$OUT"
    reset_root; base_env 'TARANTULA_SERVER_BINDD=127.0.0.1:1'
    ops config check; eq "variável com erro de digitação = 2" 2 "$RC"; has "diz desconhecida" "desconhecida"
    reset_root; base_env 'TARANTULA_SERVER_BIND=0.0.0.0:8080'
    ops config check; eq "bind fora do loopback = 2" 2 "$RC"
    reset_root; base_env 'TARANTULA_NATS_URL=nats://10.0.0.5:4222'
    ops config check; eq "nats:// fora do loopback = 2" 2 "$RC"
    reset_root; base_env 'TARANTULA_NATS_URL=nats://127.0.0.1:4222'
    ops config check; [ "$RC" -le 1 ] && ok || bad "nats:// em loopback é aceito (controle positivo)" "$OUT"
    reset_root; base_env 'TARANTULA_ARTIFACT_KEY_FILE=/inexistente'
    ops config check; eq "NOME_FILE para arquivo ausente = 2" 2 "$RC"
    reset_root; base_env
    cp "$R/etc/tarantula-server/secrets/totp_key" "$R/etc/tarantula-server/secrets/credential_key"
    ops config check; [ "$RC" -le 1 ] && ok || bad "(credential_key não configurada ainda: sem repetição visível)" "$OUT"
    printf 'TARANTULA_CREDENTIAL_KEY_FILE=%s\n' "$R/etc/tarantula-server/secrets/credential_key" >>"$R/etc/tarantula-server/server.env"
    ops config check; eq "chaves repetidas = 2" 2 "$RC"; has "diz repetida" "repete outra chave"
    reset_root; base_env
    chmod 0644 "$R/etc/tarantula-server/secrets/totp_key"
    ops config check; eq "chave legível por todos = 2" 2 "$RC"
fi

# ============================================================================ doctor: permissões
if in_group doctor; then
    reset_root; base_env
    ops doctor
    [ "$RC" -le 1 ] && ok || bad "baseline do doctor sem FALHAS (controle positivo dos testes de falha abaixo)" "$OUT"
    has "sistema Ubuntu 26.04 reconhecido" "Ubuntu 26.04"
    has "secret 0640 root:tarantula-server aprovado (controle positivo)" "[ok]"
    chmod 0644 "$R/etc/tarantula-server/secrets/totp_key"
    ops doctor; eq "segredo 0644 = falha (2)" 2 "$RC"; has "diz o chmod" "chmod 640"
    chmod 0640 "$R/etc/tarantula-server/secrets/totp_key"
    printf 'postgres://tarantula_owner:x@h/db' >"$R/etc/tarantula-server/secrets/migration_database_url"
    chown root:tarantula-server "$R/etc/tarantula-server/secrets/migration_database_url"; chmod 0640 "$R/etc/tarantula-server/secrets/migration_database_url"
    ops doctor; eq "credencial do dono legível pelo grupo do serviço = falha (2)" 2 "$RC"
    chown root:root "$R/etc/tarantula-server/secrets/migration_database_url"; chmod 0600 "$R/etc/tarantula-server/secrets/migration_database_url"
    ops doctor; has "credencial do dono 0600 root:root aprovada" "migration_database_url"
    hasnt "doctor nunca imprime o conteúdo da credencial" "tarantula_owner:x"
    sed -i 's#^APP_KEY=.*#APP_KEY=#' "$R/etc/tarantula-web/web.env"
    ops doctor; eq "APP_KEY vazia = falha (2)" 2 "$RC"; has "diz APP_KEY" "APP_KEY"
    printf 'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian 12"\n' >"$R/etc/os-release"
    ops doctor; has "SO fora da matriz = aviso" "fora da matriz"
    printf 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04"\n' >"$R/etc/os-release"
    ops doctor; has "24.04 avisa que a WEB .deb não instala" "NÃO instala"
fi

# ============================================================================ manutenção
if in_group manutencao; then
    reset_root
    ops maintenance on --dry-run
    eq "maintenance on --dry-run sai 0" 0 "$RC"
    has "usa a revisão lida (7) e LIGAR" "--if-match 7 --set enabled=true --set confirmation=LIGAR"
    ops maintenance off --dry-run
    has "desligar usa DESLIGAR" "--set enabled=false --set confirmation=DESLIGAR"
    : >"$FAKE/cli_calls"
    ops maintenance on
    OUT=$(tail -n1 "$FAKE/cli_calls"); has "execução real chama set" "maintenance set --if-match 7 --set enabled=true --set confirmation=LIGAR"
    eq "nenhum argumento carrega senha ou código" 0 "$(grep -ciE 'password|totp|senha|--secret' "$FAKE/cli_calls")"
    ops maintenance status; eq "status vai ao cliente (get)" "maintenance get" "$(tail -n1 "$FAKE/cli_calls")"
    printf 'postgres://tarantula_owner:x@h/db' >"$R/etc/tarantula-server/secrets/migration_database_url"
    ops maintenance off --console --dry-run; has "--console usa o dono (dry-run)" "[dry-run] run_owner"
fi

# ============================================================================ setup
if in_group setup; then
    reset_root
    printf 'MemTotal: 4000000 kB\n' >"$R/etc/os-release.mem"; mkdir -p "$R/proc"; printf 'MemTotal: 4000000 kB\n' >"$R/proc/meminfo"
    setup --list-steps; eq "--list-steps sai 0" 0 "$RC"; has "lista as etapas" "migrate"
    setup --only nada; eq "etapa desconhecida = 64" 64 "$RC"
    setup --bogus; eq "opção desconhecida = 64" 64 "$RC"
    before=$(find "$R" -type f | sort | xargs sha256sum | sha256sum)
    mkdir -p "$T/blk"; printf 'h\n' >"$T/blk/passwords.txt"; printf 's' >"$T/blk/passwords.txt.sig"
    setup --dry-run --yes --public-url https://t.lab.invalid --self-signed --blocklist-dir "$T/blk" --blocklist-public-key "$(printf 'a%.0s' $(seq 64))" --skip preflight,packages,debs; after=$(find "$R" -type f | sort | xargs sha256sum | sha256sum)
    eq "--dry-run sai 0" 0 "$RC"; has "dry-run chegou até a etapa tls" "etapa: tls"
    eq "--dry-run não altera NENHUM arquivo" "$before" "$after"
    # secrets: idempotente, 0640, 64 hex, distintas, valores nunca impressos
    reset_root
    setup --only secrets --yes; eq "secrets sai 0" 0 "$RC"
    n=$(find "$R/etc/tarantula-server/secrets" -type f | wc -l); eq "gerou 4 chaves" 4 "$n"
    ok_fmt=1
    for f in "$R"/etc/tarantula-server/secrets/*; do
        [ "$(stat -c '%a %U:%G' "$f")" = "640 root:tarantula-server" ] || ok_fmt=0
        tr -d '\n' <"$f" | grep -Eqx '[0-9a-f]{64}' || ok_fmt=0
    done
    eq "chaves 64 hex, 0640 root:tarantula-server" 1 "$ok_fmt"
    eq "chaves distintas entre si" 4 "$(for f in "$R"/etc/tarantula-server/secrets/*; do cat "$f"; echo; done | sort -u | wc -l)"
    for f in "$R"/etc/tarantula-server/secrets/*; do
        v=$(cat "$f"); case $OUT in *"$v"*) bad "setup imprimiu uma chave" ;; *) ok ;; esac
    done
    grep -q 'base64:' "$R/etc/tarantula-web/web.env" && ok || bad "APP_KEY gerada"
    sum1=$(cat "$R"/etc/tarantula-server/secrets/* "$R/etc/tarantula-web/web.env" | sha256sum)
    setup --only secrets --yes; eq "segunda execução sai 0" 0 "$RC"
    sum2=$(cat "$R"/etc/tarantula-server/secrets/* "$R/etc/tarantula-web/web.env" | sha256sum)
    eq "segunda execução NÃO muda nenhum segredo" "$sum1" "$sum2"
    has "diz que manteve" "mantida"
    ak=$(grep '^APP_KEY=' "$R/etc/tarantula-web/web.env"); case $(cat "$R/var/log/tarantula/setup.log") in *"${ak#APP_KEY=}"*) bad "o log contém a APP_KEY" ;; *) ok ;; esac
    case $(cat "$R/var/log/tarantula/setup.log") in *"$(cat "$R/etc/tarantula-server/secrets/totp_key")"*) bad "o log contém uma chave" ;; *) ok ;; esac
    [ "$(stat -c '%a' "$R/var/log/tarantula/setup.log")" = 600 ] && ok || bad "log do setup 0600"
    # config: não sobrescreve valor existente diferente com --yes; grava o ausente; remove o comentário
    cat >>"$R/etc/tarantula-server/server.env" <<'EOF'
TARANTULA_PUBLIC_URL=https://antigo.lab.invalid
EOF
    setup --only config --yes --public-url https://novo.lab.invalid; eq "config sem a lista de senhas = PENDENTE (1), não concluída" 1 "$RC"; has "diz PENDÊNCIAS" "PENDÊNCIAS"
    eq "e não foi marcada como concluída" 0 "$(grep -c '^config$' "$R/var/lib/tarantula-setup/done" 2>/dev/null)"
    eq "valor existente diferente NÃO é sobrescrito sob --yes" "https://antigo.lab.invalid" "$(grep '^TARANTULA_PUBLIC_URL=' "$R/etc/tarantula-server/server.env" | cut -d= -f2)"
    has "avisa que manteve" "mantido"
    grep -q '^TARANTULA_TOTP_KEY_FILE=/etc/tarantula-server/secrets/totp_key$' "$R/etc/tarantula-server/server.env" && ok || bad "gravou TOTP_KEY_FILE onde só havia o exemplo comentado"
    eq "não duplicou a chave" 1 "$(grep -c '^TARANTULA_TOTP_KEY_FILE=' "$R/etc/tarantula-server/server.env")"
    setup --only config --yes --overwrite-config --public-url https://novo.lab.invalid; eq "com --overwrite-config e --yes (ainda sem a lista) = 1" 1 "$RC"
    eq "--overwrite-config troca o valor (controle positivo)" "https://novo.lab.invalid" "$(grep '^TARANTULA_PUBLIC_URL=' "$R/etc/tarantula-server/server.env" | cut -d= -f2)"
    [ "$(stat -c '%a %U:%G' "$R/etc/tarantula-web/web.env")" = "640 root:tarantula-web" ] && ok || bad "web.env manteve dono e modo"
    setup --only config --yes --public-url http://inseguro.test; eq "URL pública sem https = 64" 64 "$RC"
    setup --only config --yes --public-url 'https://x.lab.invalid;evil'; eq "URL pública com ';' = 64" 64 "$RC"
    setup --only config --yes --db-name 'Banco-1'; eq "--db-name inválido = 64" 64 "$RC"
    # apt/dpkg: sem --deb-dir e sem pacote instalado, falha com instrução
    reset_root
    cat >"$FAKE/bin/dpkg-query" <<'EOF'
#!/bin/sh
exit 1
EOF
    setup --only debs --yes; eq "sem --deb-dir e sem pacote: 78" 78 "$RC"; has "diz como obter os .deb" "package_deb.py"
    # SHA-256 errado recusa; certo aceita (dpkg-deb falso)
fi

if in_group setup2; then
    hex64=$(printf 'a%.0s' $(seq 64))
    # ---------------- M1: lista de senhas copiada COMO o usuário do serviço (nunca `install -o` do root em diretório dele)
    reset_root
    mkdir -p "$T/blk"; printf 'h\n' >"$T/blk/passwords.txt"; printf 's' >"$T/blk/passwords.txt.sig"
    setup --only config --yes --blocklist-dir "$T/blk" --blocklist-public-key "$hex64"
    b=$R/var/lib/tarantula-server/data/blocklist
    eq "controle: sem symlink a lista é copiada, dono tarantula-server 0640" "tarantula-server 640" "$(stat -c '%U %a' "$b/passwords.txt" 2>/dev/null)"
    reset_root
    mkdir -p "$R/etc/alvo-root"; chmod 0755 "$R/etc/alvo-root"
    runuser -u tarantula-server -- sh -c "mkdir -p '$R/var/lib/tarantula-server/data' && ln -s '$R/etc/alvo-root' '$R/var/lib/tarantula-server/data/blocklist'"
    setup --only config --yes --blocklist-dir "$T/blk" --blocklist-public-key "$hex64"
    eq "symlink plantado pelo serviço para um diretório do root: nada é escrito nele" 0 "$(find "$R/etc/alvo-root" -type f | wc -l)"
    [ "$RC" -ne 0 ] && ok || bad "e o setup falha em vez de seguir (rc=$RC)" "$OUT"

    # ---------------- M2/M5: credenciais do PostgreSQL
    reset_root
    setup --only postgres --yes; eq "postgres (papéis novos) sai 0" 0 "$RC"
    eq "database_url 0640 root:tarantula-server" "640 root:tarantula-server" "$(stat -c '%a %U:%G' "$R/etc/tarantula-server/secrets/database_url")"
    eq "migration_database_url 0600 root:root" "600 root:root" "$(stat -c '%a %U:%G' "$R/etc/tarantula-server/secrets/migration_database_url")"
    eq "recovery_database_url 0600 root:root" "600 root:root" "$(stat -c '%a %U:%G' "$R/etc/tarantula-server/secrets/recovery_database_url")"
    eq "nenhum .new sobra" 0 "$(find "$R/etc/tarantula-server/secrets" -name '*.new' | wc -l)"
    OUT=$(cat "$FAKE/sql_log")
    has "a sessão desliga log_statement" "SET log_statement = 'none'"
    has "a sessão desliga log_min_duration_statement" "SET log_min_duration_statement = -1"
    has "a sessão desliga log_min_duration_sample" "SET log_min_duration_sample = -1"
    has "a sessão zera log_transaction_sample_rate" "SET log_transaction_sample_rate = 0"
    pwapp=$(sed -n 's#^postgres://tarantula_app:##p' "$R/etc/tarantula-server/secrets/database_url" | cut -d@ -f1)
    has "a senha do arquivo é a que foi para o SQL (consistência)" "PASSWORD '$pwapp'"
    setup --only postgres --yes; case $OUT in *"$pwapp"*) bad "o setup imprimiu a senha" ;; *) ok ;; esac
    # arquivo existente com formato desconhecido + papel ausente: NÃO sobrescreve sem confirmação
    reset_root
    short=curta; old_url="postgres://tarantula_app:${short}@h/db"; printf '%s' "$old_url" >"$R/etc/tarantula-server/secrets/database_url"; chown root:tarantula-server "$R/etc/tarantula-server/secrets/database_url"; chmod 0640 "$R/etc/tarantula-server/secrets/database_url"
    setup --only postgres --yes; eq "arquivo de formato desconhecido + papel ausente: PENDENTE (1)" 1 "$RC"
    eq "o arquivo existente NÃO foi sobrescrito" "$old_url" "$(cat "$R/etc/tarantula-server/secrets/database_url")"
    case $(cat "$FAKE/sql_log") in *"CREATE ROLE tarantula_app"*) bad "criou o papel com senha nova mesmo assim" ;; *) ok ;; esac
    setup --only postgres --yes --reset-db-passwords; eq "com --reset-db-passwords e --yes sai 0 (controle positivo)" 0 "$RC"
    case $(cat "$R/etc/tarantula-server/secrets/database_url") in *curta*) bad "o arquivo não foi trocado com a bandeira" ;; *) ok ;; esac
    # papel existe e o arquivo não: PENDENTE, nada criado
    reset_root
    echo tarantula_app >"$FAKE/roles"
    setup --only postgres --yes; eq "papel existente sem arquivo de senha: PENDENTE (1)" 1 "$RC"
    [ ! -e "$R/etc/tarantula-server/secrets/database_url" ] && ok || bad "criou o arquivo mesmo sem a bandeira"
    case $(cat "$FAKE/sql_log") in *"ALTER ROLE tarantula_app PASSWORD"*) bad "trocou a senha sem a bandeira" ;; *) ok ;; esac
    # SQL falha: nenhum arquivo, nenhum .new
    reset_root
    : >"$FAKE/psql_fail"
    setup --only postgres --yes; eq "SQL que falha = 2" 2 "$RC"
    eq "e nenhum arquivo de credencial (nem .new) fica" 0 "$(find "$R/etc/tarantula-server/secrets" -type f | wc -l)"

    # ---------------- M4: .deb de fora
    reset_root
    mkdir -p "$T/debs"; printf 'conteudo-deb' >"$T/debs/tarantula-server_0.2.0-1_amd64.deb"
    sum=$(sha256sum "$T/debs/tarantula-server_0.2.0-1_amd64.deb" | cut -d' ' -f1)
    setup --only debs --yes --deb-dir "$T/debs"; eq "sem --sha256sums e sem terminal, mesmo com --yes: 78" 78 "$RC"
    eq "e o apt não foi chamado" 0 "$(wc -l <"$FAKE/apt_calls")"
    printf '%s  tarantula-server_0.2.0-1_amd64.deb\n' "$(printf 'x%.0s' $(seq 64))" >"$T/sums.bad"
    setup --only debs --yes --deb-dir "$T/debs" --sha256sums "$T/sums.bad"; eq "hash que não consta = 2" 2 "$RC"
    eq "e o apt não foi chamado (hash errado)" 0 "$(wc -l <"$FAKE/apt_calls")"
    printf '%s  tarantula-server_0.2.0-1_amd64.deb\n' "$sum" >"$T/sums.ok"
    setup --only debs --yes --deb-dir "$T/debs" --sha256sums "$T/sums.ok"; eq "hash certo sai 0 (controle positivo)" 0 "$RC"
    OUT=$(cat "$FAKE/apt_calls")
    has "usa --no-remove" "--no-remove"
    case $OUT in *"$T/debs/"*) bad "instalou o ORIGINAL em vez da cópia do root" "$OUT" ;; *) ok ;; esac
    has "instala a cópia (diretório temporário do root)" "/tarantula-server_0.2.0-1_amd64.deb"
    # NATS fornecido pelo operador: nada é executado em --dry-run
    reset_root
    printf '#!/bin/sh\ntouch "%s/executou"\n' "$T" >"$T/natsfake"; chmod 0755 "$T/natsfake"
    setup --only nats --dry-run --nats-bin "$T/natsfake"; eq "nats --dry-run com --nats-bin sai 0" 0 "$RC"
    [ ! -e "$T/executou" ] && ok || bad "o binário do operador foi EXECUTADO em dry-run"
    setup --only nats --yes --nats-bin "$T/natsfake"; [ "$RC" -ne 0 ] && ok || bad "nats-bin sem terminal passou com --yes (rc=$RC)" "$OUT"
    [ ! -e "$T/executou" ] && ok || bad "o binário do operador foi executado antes da confirmação"

    # ---------------- TARANTULA_TEST_ROOT só com a marca do root e sem escrita de outros; PATH fixo fora do modo de teste
    reset_root
    : >"$FAKE/calls"
    ops status server; [ -s "$FAKE/calls" ] && ok || bad "controle: com a marca 0644 do root o systemctl de mentira é usado"
    : >"$FAKE/calls"; chmod 0666 "$R/.tarantula-test-root"
    ops status server; [ ! -s "$FAKE/calls" ] && ok || bad "marca gravável por outros foi aceita"
    chmod 0644 "$R/.tarantula-test-root"; chown nobody "$R/.tarantula-test-root"; : >"$FAKE/calls"
    ops status server; [ ! -s "$FAKE/calls" ] && ok || bad "marca de outro dono foi aceita"
    chown root "$R/.tarantula-test-root"
fi

if [ "$GROUP" = all ] || [ "$GROUP" = lib ]; then
    reset_root
    R_SAVE=$R
    f=$T/x.env
    printf '# comentário\n#CHAVE=exemplo\nOUTRA=1\n' >"$f"; chmod 0640 "$f"; chown root:tarantula-server "$f"
    # shellcheck source=../ops-lib.sh
    . "$OPS_DIR/ops-lib.sh"
    R=$R_SAVE
    OPS_VALUE='v@lor' env_set "$f" CHAVE
    OUT=$(cat "$f"); has "env_set troca a linha comentada" "CHAVE=v@lor"; hasnt "e não deixa a duplicata comentada" "#CHAVE"
    eq "env_set preserva modo e dono" "640 root:tarantula-server" "$(stat -c '%a %U:%G' "$f")"
    OPS_VALUE='novo' env_set "$f" CHAVE; eq "env_set troca a ativa sem duplicar" 1 "$(grep -c '^CHAVE=' "$f")"
    OPS_VALUE='z' env_set "$f" NOVA; eq "env_set acrescenta a ausente" "z" "$(env_get "$f" NOVA)"
    eq "env_get lê a última ativa" "novo" "$(env_get "$f" CHAVE)"
    eq "env_get ignora comentada" "" "$(env_get "$f" COMENTARIO)"
    printf 'A="entre aspas"\n' >"$f"; eq "env_get tira aspas externas" "entre aspas" "$(env_get "$f" A)"
fi

echo
echo "resultado: $PASS ok, $FAILN falhas, $SKIP puladas"
[ "$FAILN" -eq 0 ]
