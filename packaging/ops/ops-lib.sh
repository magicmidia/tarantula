# shellcheck shell=bash disable=SC2034,SC2016
# Funções comuns de `tarantula` e `tarantula-setup` (não é executável: é lido por `source`).
# Regras: segredo nunca em argv, em log nem em eco; só leitura de arquivo de configuração por chave (nunca `source` de .env).

EX_OK=0
EX_WARN=1     # aviso: funciona, mas degradado
EX_FAIL=2     # falha: componente parado, checagem reprovada, ação não concluída
EX_USAGE=64   # uso incorreto (comando ou opção desconhecida)
EX_UNAVAIL=69 # ferramenta ou componente necessário ausente
EX_NOPERM=77  # precisa de root
EX_CONFIG=78  # pré-requisito ou configuração não atendidos
EX_CANCEL=130 # cancelado pelo operador

# Raiz alternativa SÓ para os testes automatizados: vale apenas se existir o arquivo-marca dentro dela.
R=""
# Só vale se a marca for do root e ninguém mais puder escrevê-la (um ambiente herdado não redireciona um comando de root).
if [ -n "${TARANTULA_TEST_ROOT:-}" ] && [ -f "${TARANTULA_TEST_ROOT}/.tarantula-test-root" ] \
    && [ "$(stat -c '%u' "${TARANTULA_TEST_ROOT}/.tarantula-test-root")" = 0 ] \
    && [ $((8#$(stat -c '%a' "${TARANTULA_TEST_ROOT}/.tarantula-test-root") & 8#022)) -eq 0 ]; then
    R=${TARANTULA_TEST_ROOT%/}
fi
# PATH fixo (um PATH herdado não faz um comando de root executar o que não é do sistema); os testes mantêm o deles.
[ -n "$R" ] || export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    C_RED=$'\033[31m' C_GRN=$'\033[32m' C_YLW=$'\033[33m' C_DIM=$'\033[2m' C_RST=$'\033[0m'
else
    C_RED="" C_GRN="" C_YLW="" C_DIM="" C_RST=""
fi

say() { printf '%s\n' "$*"; }
warn() { printf '%saviso:%s %s\n' "$C_YLW" "$C_RST" "$*" >&2; }
err() { printf '%serro:%s %s\n' "$C_RED" "$C_RST" "$*" >&2; }
die() { # die <código> <mensagem>
    local code=$1
    shift
    err "$*"
    exit "$code"
}

is_root() { [ "$(id -u)" -eq 0 ]; }
need_root() { is_root || die "$EX_NOPERM" "precisa de root: rode com sudo (${1:-esta operação})."; }
have() { command -v "$1" >/dev/null 2>&1; }

# env_get <arquivo> <CHAVE>: valor da ÚLTIMA linha `CHAVE=valor` não comentada (sem aspas externas, sem expansão). Vazio se ausente.
env_get() {
    [ -r "$1" ] || return 0
    awk -v k="$2" '
        /^[[:space:]]*#/ { next }
        { line = $0; sub(/^[[:space:]]+/, "", line) }
        index(line, k "=") == 1 { v = substr(line, length(k) + 2); found = 1 }
        END { if (found) { sub(/\r$/, "", v); if (v ~ /^".*"$/ || v ~ /^'"'"'.*'"'"'$/) v = substr(v, 2, length(v) - 2); print v } }
    ' "$1"
}

# env_set <arquivo> <CHAVE>: grava CHAVE=$VALUE_ENV (o valor vem do AMBIENTE `OPS_VALUE`, nunca de argv), preservando dono e modo.
# Troca a primeira linha não comentada da chave; se só houver a linha comentada `#CHAVE=`, ela é substituída; senão acrescenta.
env_set() {
    local file=$1 key=$2 tmp
    tmp=$(mktemp "${file}.XXXXXX")
    # duas passadas: acha a linha ativa (ou, na falta dela, a primeira comentada) e a troca; sem nenhuma, acrescenta.
    awk -v k="$key" '
        BEGIN { v = ENVIRON["OPS_VALUE"] }
        FNR == NR { l = $0; sub(/^[[:space:]]+/, "", l)
            if (index(l, k "=") == 1) { if (!act) act = NR } else if (l ~ ("^#[[:space:]]*" k "=")) { if (!com) com = NR }
            next }
        { target = act ? act : com }
        FNR == target { print k "=" v; next }
        { print }
        END { if (!act && !com) print k "=" v }
    ' "$file" "$file" >"$tmp"
    chmod --reference="$file" "$tmp"
    chown --reference="$file" "$tmp"
    mv -f "$tmp" "$file"
}

# Máscara de uma linha CHAVE=valor para exibição: segredo e URL com senha viram `****`.
mask_env_line() {
    awk '
        function secret(name) { return name ~ /(KEY|SECRET|PASSWORD|TOKEN)$/ || name ~ /^TARANTULA_(DATABASE|MIGRATION_DATABASE|RECOVERY_DATABASE|RESTORE_DATABASE|BACKUP_DATABASE)_URL$/ }
        /^[[:space:]]*($|#)/ { next }
        {
            i = index($0, "="); if (i == 0) { print "(linha inválida) " substr($0, 1, 20) "..."; next }
            name = substr($0, 1, i - 1); gsub(/[[:space:]]/, "", name); val = substr($0, i + 1)
            if (name == "APP_KEY") { print name "=" (val == "" ? "(VAZIA)" : "(definida)"); next }
            if (secret(name) && name !~ /_FILE$/) { print name "=" (val == "" ? "(vazia)" : "****"); next }
            gsub(/:\/\/[^:\/@ ]+:[^@ ]+@/, "://****:****@", val)
            print name "=" val
        }
    ' "$1"
}

# redact: filtro de fluxo que apaga o que parece segredo (melhor esforço; a fonte não deveria registrar nenhum).
redact() {
    sed -u -E \
        -e 's#(://[^:/@ ]*:)[^@ ]+@#\1***@#g' \
        -e 's#(://)[^:/@ ]+@#\1***@#g' \
        -e 's#(Bearer )[A-Za-z0-9._~+/=-]+#\1***#g' \
        -e 's#(TARENR_|TARREC-)[A-Za-z0-9-]+#\1***#g' \
        -e 's#(base64:)[A-Za-z0-9+/=]{16,}#\1***#g' \
        -e 's#((password|secret|token|app_key)[A-Za-z_]*"? *[=:] *)"[^"]*"#\1"***"#gI' \
        -e "s#((password|secret|token|app_key)[A-Za-z_]*'? *[=:] *)'[^']*'#\\1'***'#gI" \
        -e 's#((password|secret|token|app_key)[A-Za-z_]*[=:] *)[^ ,"]+#\1***#gI' \
        -e 's#[0-9a-fA-F]{64}#[hex64]#g'
}

# jstr <texto>: string JSON escapada (sem controles).
jstr() {
    local s
    s=$(printf '%s' "$1" | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' | tr '\n\t' '  ' | tr -d '\000-\010\013-\037')
    printf '"%s"' "$s"
}

# port_open <host> <porta>: conexão TCP em até 2 s (sem enviar nada).
port_open() {
    timeout 2 bash -c 'exec 3<>"/dev/tcp/$1/$2"' _ "$1" "$2" >/dev/null 2>&1
}

# http_probe <host> <porta> <caminho>: GET HTTP/1.0 em até 5 s. Define HTTP_CODE (0 = sem resposta) e HTTP_BODY (até 8 KiB).
HTTP_CODE=0
HTTP_BODY=""
http_probe() {
    local host=$1 port=$2 path=$3 raw
    HTTP_CODE=0
    HTTP_BODY=""
    case $host in *[!A-Za-z0-9.:-]* | "") return 1 ;; esac
    case $path in /*) ;; *) return 1 ;; esac
    raw=$(timeout 5 bash -c 'exec 3<>"/dev/tcp/$1/$2" || exit 1; printf "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n" "$3" "$1" >&3; head -c 8192 <&3' _ "$host" "$port" "$path" 2>/dev/null) || return 1
    HTTP_CODE=$(printf '%s' "$raw" | head -n1 | awk '{print $2}')
    case $HTTP_CODE in '' | *[!0-9]*) HTTP_CODE=0 ; return 1 ;; esac
    HTTP_BODY=$(printf '%s' "$raw" | sed '1,/^\r\{0,1\}$/d')
}

# version_ge <a> <b>: a >= b (ordem de versão do `sort -V`).
version_ge() { [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n1)" = "$2" ]; }

# os_field <CAMPO>: campo de /etc/os-release.
os_field() {
    awk -F= -v k="$1" '$1 == k { v = $2; gsub(/^"|"$/, "", v); print v }' "$R/etc/os-release" 2>/dev/null | head -n1
}

# human_kib <kib>: tamanho legível.
human_kib() {
    awk -v k="$1" 'BEGIN { if (k >= 1048576) printf "%.1f GiB", k / 1048576; else printf "%.0f MiB", k / 1024 }'
}

# free_kib <caminho>: espaço livre em KiB do sistema de arquivos do caminho (ou do ancestral que existe).
free_kib() {
    local p=$1
    while [ ! -e "$p" ] && [ "$p" != / ]; do p=$(dirname "$p"); done
    df -Pk "$p" 2>/dev/null | awk 'NR == 2 { print $4 }'
}

# loopback_host <host>: 127.0.0.0/8, ::1 ou localhost.
loopback_host() {
    case $1 in 127.* | ::1 | "[::1]" | localhost) return 0 ;; *) return 1 ;; esac
}

# split_hostport <host:porta> -> SPLIT_HOST, SPLIT_PORT
SPLIT_HOST=""
SPLIT_PORT=""
split_hostport() {
    SPLIT_PORT=${1##*:}
    SPLIT_HOST=${1%:*}
    SPLIT_HOST=${SPLIT_HOST#[}
    SPLIT_HOST=${SPLIT_HOST%]}
}

# unit_loaded <unidade>: a unidade existe no systemd.
unit_loaded() {
    local s
    s=$(systemctl show -p LoadState --value "$1" 2>/dev/null) || return 1
    [ "$s" = loaded ]
}
