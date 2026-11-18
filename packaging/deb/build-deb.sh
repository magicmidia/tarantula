#!/bin/sh
# Monta os três .deb (tarantula-server, tarantula-agent, tarantula-web) com `dpkg-deb`, dentro do contêiner de empacotamento
# (packaging/deb/Containerfile); nada depende do Windows. Entradas: /bins (binários Rust do estágio builder do SERVER),
# /webapp (aplicação montada pelo estágio `app` da WEB) e /packaging (este diretório). Saída: /dist. SEM assinatura (DEC-133).
set -eu

version=${DEB_VERSION:?defina DEB_VERSION (ex.: 0.1.0-1)}
src=/packaging/deb
dist=/dist
work=/tmp/pkgtree
umask 022
rm -rf "$work"
mkdir -p "$dist" "$work"

# finish <nome> <árvore>: control, conffiles, scripts, md5sums e o próprio .deb (xz: lido por qualquer dpkg suportado).
finish() {
    name=$1
    tree=$2
    arch=$(sed -n 's/^Architecture: //p' "$src/$3/control")
    install -d -m 0755 "$tree/DEBIAN"
    sed "s/@VERSION@/$version/" "$src/$3/control" > "$tree/DEBIAN/control"
    install -m 0644 "$src/$3/conffiles" "$tree/DEBIAN/conffiles"
    for script in postinst prerm postrm; do
        if [ -f "$src/$3/$script" ]; then
            install -m 0755 "$src/$3/$script" "$tree/DEBIAN/$script"
        fi
    done
    install -D -m 0644 "$src/copyright" "$tree/usr/share/doc/$name/copyright"
    (cd "$tree" && find . -type f ! -path './DEBIAN/*' -print0 | sort -z | xargs -0 md5sum | sed 's# \./# #' > DEBIAN/md5sums)
    dpkg-deb --root-owner-group -Zxz --build "$tree" "$dist/${name}_${version}_${arch}.deb" >/dev/null
}

# --- tarantula-server -----------------------------------------------------------------------------------
t=$work/server
install -D -m 0755 /bins/tarantula-server "$t/usr/bin/tarantula-server"
install -D -m 0755 /bins/tarantula "$t/usr/bin/tarantula"
install -D -m 0755 /packaging/common/entrypoint.sh "$t/usr/lib/tarantula-server/entrypoint.sh"
# Comando de operação `tarantula` (status/start/stop/health/doctor/config/setup...). Em /usr/sbin de propósito: /usr/bin/tarantula é o CLIENTE da
# API (repassa-se a ele o que o comando de operação não reconhece). A lista de variáveis (config check) vem de docs/operacao/variaveis.json
# (tools/package_deb.py a copia para packaging/ops; ausente = a validação de nomes é pulada com aviso).
install -D -m 0755 /packaging/ops/tarantula "$t/usr/sbin/tarantula"
install -D -m 0755 /packaging/ops/tarantula-setup "$t/usr/sbin/tarantula-setup"
install -D -m 0644 /packaging/ops/ops-lib.sh "$t/usr/lib/tarantula-server/ops-lib.sh"
if [ -f /packaging/ops/variaveis.json ]; then install -D -m 0644 /packaging/ops/variaveis.json "$t/usr/share/tarantula-server/variaveis.json"; fi
install -D -m 0644 "$src/server/tarantula-server.service" "$t/usr/lib/systemd/system/tarantula-server.service"
install -D -m 0644 "$src/server/server.env" "$t/etc/tarantula-server/server.env"
install -D -m 0644 "$src/server/README.Debian" "$t/usr/share/doc/tarantula-server/README.Debian"
finish tarantula-server "$t" server

# --- tarantula-agent ------------------------------------------------------------------------------------
t=$work/agent
install -D -m 0755 /bins/tarantula-agent "$t/usr/bin/tarantula-agent"
install -D -m 0755 /packaging/ops/tarantula-agentctl "$t/usr/sbin/tarantula-agentctl"
install -D -m 0644 "$src/agent/tarantula-agent.service" "$t/usr/lib/systemd/system/tarantula-agent.service"
install -D -m 0644 "$src/agent/agent.toml" "$t/etc/tarantula-agent/agent.toml"
install -D -m 0644 "$src/agent/README.Debian" "$t/usr/share/doc/tarantula-agent/README.Debian"
finish tarantula-agent "$t" agent

# --- tarantula-web (aplicação somente leitura + site nginx; a entrega primária é a imagem OCI) ----------------
t=$work/web
install -d -m 0755 "$t/usr/share"
cp -a /webapp "$t/usr/share/tarantula-web"
find "$t/usr/share/tarantula-web" -type d -exec chmod 755 {} +
find "$t/usr/share/tarantula-web" -type f -exec chmod u=rw,go=r {} +
rm -f "$t/usr/share/tarantula-web/.env"
ln -s /etc/tarantula-web/web.env "$t/usr/share/tarantula-web/.env"
install -D -m 0640 "$src/web/web.env" "$t/etc/tarantula-web/web.env"
install -D -m 0644 "$src/web/php-fpm.conf" "$t/etc/tarantula-web/php-fpm.conf"
install -D -m 0755 "$src/web/php-fpm-run" "$t/usr/lib/tarantula-web/php-fpm-run"
install -D -m 0644 "$src/web/tarantula-web.service" "$t/usr/lib/systemd/system/tarantula-web.service"
install -D -m 0644 "$src/web/tarantula-web.nginx" "$t/etc/nginx/sites-available/tarantula-web"
finish tarantula-web "$t" web

ls -l "$dist"
