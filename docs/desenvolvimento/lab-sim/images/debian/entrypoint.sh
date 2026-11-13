#!/bin/sh
# Entrypoint das personas do laboratório de simuladores (DEC-113/DEC-126). Só teste; dados sintéticos.
# Papel escolhido por TSIM_ROLE: ssh | telnet | rest | snmp.
# Segredos chegam em /run/tsim/secret.env (montado somente leitura por lab_sim.py; nunca na imagem).
# Chaves de host SSH são geradas a cada início do contêiner (nada de chave dentro da imagem).
set -eu

ROLE="${TSIM_ROLE:?TSIM_ROLE ausente}"
FIXTURE="${TSIM_FIXTURE:-}"

if [ -f /run/tsim/secret.env ]; then
    # Cópia legível pelo usuário tsim (sessões SSH rodam como tsim, não como root).
    tr -d '\r' < /run/tsim/secret.env > /etc/tsim/secret.env.tmp
    install -m 0400 -o tsim -g tsim /etc/tsim/secret.env.tmp /etc/tsim/secret.env
    rm -f /etc/tsim/secret.env.tmp
    set -a
    . /etc/tsim/secret.env
    set +a
fi

if [ -n "$FIXTURE" ]; then
    printf 'TSIM_FIXTURE_DIR=/opt/tsim/fixtures/%s\n' "$FIXTURE" > /etc/tsim/persona.conf
fi

case "$ROLE" in
    ssh)
        : "${FIXTURE:?TSIM_FIXTURE ausente}" "${TSIM_PASSWORD:?TSIM_PASSWORD ausente}"
        PROFILE="${TSIM_SSH_PROFILE:-modern}"
        install -m 0644 "/opt/tsim/fixtures/$FIXTURE/banner.txt" /etc/issue.net
        rm -f /etc/ssh/ssh_host_*
        ssh-keygen -A >/dev/null 2>&1
        printf 'tsim:%s\n' "$TSIM_PASSWORD" | chpasswd
        if [ -f /run/tsim/authorized_keys ]; then
            install -m 0644 /run/tsim/authorized_keys /etc/tsim/authorized_keys
        fi
        mkdir -p /run/sshd
        cat /etc/tsim/ssh/sshd_config.base "/etc/tsim/ssh/sshd_config.$PROFILE" > /etc/ssh/sshd_config
        # TSIM_SSH_PTY=1: a persona oferece PTY (o terminal remoto do AGENT exige); o padrão continua `PermitTTY no`.
        if [ "${TSIM_SSH_PTY:-0}" = 1 ]; then sed -i 's/^PermitTTY no$/PermitTTY yes/' /etc/ssh/sshd_config; fi
        /usr/sbin/sshd -t -f /etc/ssh/sshd_config
        printf 'perfil SSH: %s\n' "$PROFILE"
        exec /usr/sbin/sshd -D -e -f /etc/ssh/sshd_config
        ;;
    telnet)
        : "${FIXTURE:?TSIM_FIXTURE ausente}"
        exec python3 -I /opt/tsim/personas/telnet_server.py --fixture "/opt/tsim/fixtures/$FIXTURE" --port 23
        ;;
    rest)
        # TSIM_REST_API: fortios (token Bearer, padrão) | aoscx (login por cookie de sessão, usuário/senha).
        API="${TSIM_REST_API:-fortios}"
        case "$API" in
            fortios) : "${TSIM_API_TOKEN:?TSIM_API_TOKEN ausente}"; MODULE=rest_fortios.py ;;
            aoscx) MODULE=rest_aoscx.py ;;
            *) echo "TSIM_REST_API desconhecido: $API" >&2; exit 2 ;;
        esac
        cat /run/pki/server.crt /run/pki/int-ca.crt > /tmp/tsim-fullchain.pem
        exec python3 -I "/opt/tsim/personas/$MODULE" --fixture "/opt/tsim/fixtures/$FIXTURE" \
            --cert /tmp/tsim-fullchain.pem --key /run/pki/server.key --port 443
        ;;
    snmp)
        : "${TSIM_SNMP_MODE:?TSIM_SNMP_MODE ausente (v2c|v3)}"
        python3 -I /opt/tsim/personas/render_snmpd.py --fixture "/opt/tsim/fixtures/$FIXTURE" \
            --mode "$TSIM_SNMP_MODE" --out /etc/snmp/snmpd.conf
        # -ifTable: o módulo embutido de IF-MIB colidiria com o pass_persist (ifEntry vem das fixtures).
        exec /usr/sbin/snmpd -f -Lo -C -c /etc/snmp/snmpd.conf -I -ifTable
        ;;
    *)
        echo "TSIM_ROLE desconhecido: $ROLE" >&2
        exit 2
        ;;
esac
