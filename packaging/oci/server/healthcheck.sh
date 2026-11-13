#!/bin/bash
# Healthcheck do SERVER (07-T4): GET /healthz/ready no loopback (o SERVER só escuta em loopback). Só o bash da
# imagem (/dev/tcp); sem curl na imagem final. Pronto = o banco responde; o NATS ausente não derruba (DEC-071).
set -eu
bind=${TARANTULA_SERVER_BIND:-127.0.0.1:8080}
exec 3<>"/dev/tcp/${bind%:*}/${bind##*:}"
printf 'GET /healthz/ready HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n' >&3
IFS= read -r -t 5 status <&3 || exit 1
case $status in
    "HTTP/1."?" 200"*) exit 0 ;;
esac
exit 1
