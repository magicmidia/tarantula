#!/bin/sh
# Processo principal da imagem da WEB (07-T4): prepara o estado gravável, aplica as migrações do SQLite LOCAL da WEB (sessões/cache;
# o banco do SERVER nunca é tocado aqui) e supervisiona php-fpm + nginx: se um cair, o contêiner sai (o orquestrador reinicia).
set -eu

if [ -z "${APP_KEY:-}" ]; then
    echo "start: APP_KEY ausente (use APP_KEY_FILE com o caminho de um arquivo)" >&2
    exit 64
fi

state=/var/lib/tarantula-web
mkdir -p "$state/storage/app" "$state/storage/framework/cache/data" "$state/storage/framework/sessions" \
    "$state/storage/framework/views" "$state/storage/logs" /tmp/nginx
[ -e "$state/database.sqlite" ] || : > "$state/database.sqlite"
php /srv/app/artisan migrate --force --no-interaction

php-fpm -F -y /usr/local/etc/php-fpm.tarantula.conf &
fpm=$!
# -e: o nginx abre um log de erro padrão antes de ler a configuração; em /tmp (tmpfs) em vez de /var/lib/nginx (somente leitura).
nginx -e /tmp/nginx/early-error.log -g 'daemon off;' &
ngx=$!
stopping=0
trap 'stopping=1; kill -TERM "$fpm" "$ngx" 2>/dev/null || true' TERM INT

while [ "$stopping" = 0 ] && kill -0 "$fpm" 2>/dev/null && kill -0 "$ngx" 2>/dev/null; do
    sleep 1
done
kill -TERM "$fpm" "$ngx" 2>/dev/null || true
wait "$fpm" 2>/dev/null || true
wait "$ngx" 2>/dev/null || true
[ "$stopping" = 1 ] || { echo "start: php-fpm ou nginx terminou; saindo" >&2; exit 1; }
exit 0
