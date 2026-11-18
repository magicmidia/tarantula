#!/bin/bash
# shellcheck disable=SC2016 # os textos de troca têm `$` de propósito (são o código bash a quebrar)
# Mutações dos predicados de segurança do comando `tarantula`/`tarantula-setup`: quebra UMA proteção por vez numa CÓPIA dos scripts, roda o grupo
# de testes da área e exige que ele FALHE (mutação morta). Sobrevivente = teste fraco (ou camada redundante a declarar). Só em contêiner (usa run.sh).
# Uso: bash mutations.sh   (VARIAVEIS_SRC como em run.sh)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SRC=$(cd "$HERE/.." && pwd)
KILLED=0 SURVIVED=0

# mutate <nome> <grupo> <arquivo> <de> <para>: troca o TEXTO FIXO <de> por <para> na cópia e roda o grupo.
mutate() {
    local name=$1 group=$2 file=$3 from=$4 to=$5 dir
    dir=$(mktemp -d)
    cp -r "$SRC"/. "$dir"/
    if ! python3 - "$dir/$file" "$from" "$to" <<'PY'
import sys
path, old, new = sys.argv[1:4]
text = open(path, encoding="utf-8").read()
if old not in text:
    sys.exit(3)
open(path, "w", encoding="utf-8", newline="\n").write(text.replace(old, new, 1))
PY
    then
        echo "NÃO APLICADA: $name (texto não encontrado em $file)"
        SURVIVED=$((SURVIVED + 1))
        rm -rf "$dir"
        return
    fi
    if OPS_DIR=$dir GRUPO=$group bash "$HERE/run.sh" >"$dir/out.txt" 2>&1; then
        echo "SOBREVIVEU: $name  (a suíte '$group' continuou verde com a proteção quebrada)"
        SURVIVED=$((SURVIVED + 1))
    else
        echo "morta:      $name  ($(grep -c '^FALHOU' "$dir/out.txt") teste(s) falharam)"
        KILLED=$((KILLED + 1))
    fi
    rm -rf "$dir"
}

mutate "M1 logs sem redação de segredos" logs tarantula 'journalctl "${args[@]}" | redact' 'journalctl "${args[@]}"'
mutate "M2 ordem de subida invertida (web antes do postgres)" ordem tarantula 'all) ALL=1 COMPS=(postgres nats server web agent) ;;' 'all) ALL=1 COMPS=(web server nats postgres agent) ;;'
mutate "M3 web passa a controlar o php-fpm do sistema (guarda removida)" ordem tarantula 'case $C_UNIT in *php*) die "$EX_FAIL" "recusado: o php-fpm do sistema nunca é controlado por este comando" ;; esac' 'C_UNIT=${C_UNIT/tarantula-web/php8.5-fpm}'
mutate "M4 config show deixa de mascarar segredos" config ops-lib.sh 'if (secret(name) && name !~ /_FILE$/)' 'if (0)'
mutate "M5 doctor aceita segredo mais aberto que 0640" doctor tarantula '-ne 0 ]; then
        rpt_fail "$label" "modo $mode é MAIS ABERTO' '-eq 99999 ]; then
        rpt_fail "$label" "modo $mode é MAIS ABERTO'
mutate "M6 setup sobrescreve configuração existente sem a bandeira" setup tarantula-setup 'if ask_destructive "$OVERWRITE_CONFIG" "$key já está definido em $file: substituir?"; then :; else' 'if true; then :; else'
mutate "M7 setup --dry-run grava segredos" setup tarantula-setup 'if [ "$DRYRUN" -eq 1 ]; then say "[dry-run] geraria $f (64 hex, 0640 root:tarantula-server)"; continue; fi' ':'
mutate "M8 config check aceita bind fora do loopback" config ops-lib.sh 'case $1 in 127.* | ::1 | "[::1]" | localhost) return 0 ;; *) return 1 ;; esac' 'return 0'
mutate "M9 maintenance usa a confirmação errada" manutencao tarantula 'confirm_word=LIGAR' 'confirm_word=DESLIGAR'
mutate "M10 --yes passa a bastar para parar o PostgreSQL" ordem tarantula '[ "$CONFIRM_PG" -eq 1 ] && return 0' '{ [ "$CONFIRM_PG" -eq 1 ] || [ "$YES" -eq 1 ]; } && return 0'
mutate "M11 all volta a incluir o postgres na parada" ordem tarantula '[ "$name" = postgres ] || kept+=("$name")' 'kept+=("$name")'
mutate "M12 blocklist copiada com install -o do root (segue symlink do serviço)" setup2 tarantula-setup 'runuser -u tarantula-server -- sh -c '"'"'umask 027; cat >"$1"'"'"' _ "$2" <"$1" || fail "$EX_FAIL" "não consegui gravar $2 como tarantula-server"' 'install -o tarantula-server -g tarantula-server -m 0640 "$1" "$2" || fail "$EX_FAIL" "x"'
mutate "M13 arquivo de credencial de formato desconhecido é sobrescrito sem confirmação" setup2 tarantula-setup 'elif ask_destructive "$RESET_DB_PW" "$urlfile existe, mas não tem a senha no formato do setup. Substituí-lo por uma credencial NOVA?"; then :' 'elif true; then :'
mutate "M14 SQL deixa de desligar log_min_duration_sample" setup2 tarantula-setup 'SET log_min_duration_sample = -1;' ''
mutate "M15 .deb sem hash instalado com --yes (terminal dispensado)" setup2 tarantula-setup 'else ask_tty "Instalar $name?" || fail "$EX_CANCEL" "cancelado"; fi' 'else :; fi'
mutate "M16 .deb instalado a partir do original e não da cópia" setup2 tarantula-setup 'f=$WORK/$name' ':'
mutate "M17 binário NATS do operador executado em --dry-run" setup2 tarantula-setup 'say "[dry-run] copiaria $NATS_BIN' '"$NATS_BIN" --version >/dev/null 2>&1; say "[dry-run] copiaria $NATS_BIN'
mutate "M18 falha do SQL deixa o .new da credencial" setup2 tarantula-setup 'for urlfile in "${news[@]}"; do rm -f "$urlfile.new"; done' ':'
mutate "M19 TARANTULA_TEST_ROOT aceito com marca gravável por outros" setup2 ops-lib.sh '&& [ $((8#$(stat -c '"'"'%a'"'"' "${TARANTULA_TEST_ROOT}/.tarantula-test-root") & 8#022)) -eq 0 ]; then' '&& true; then'
mutate "M20 redact deixa passar nats://token@" logs ops-lib.sh "-e 's#(://)[^:/@ ]+@#\\1***@#g' \\" "-e 's#xx#xx#' \\"

echo
echo "mutações: $KILLED mortas, $SURVIVED sobreviventes/não aplicadas"
[ "$SURVIVED" -eq 0 ]
