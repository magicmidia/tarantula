"""Pacotes .deb do SERVER, do AGENT e da WEB (07-T2): construção e verificação. Só biblioteca padrão + Podman.

    python -X utf8 tools/package_deb.py build  [--version 0.1.0-1]      # exige `package_oci.py build` antes (binários e app da WEB)
    python -X utf8 tools/package_deb.py verify [--releases 24.04,26.04]
    python -X utf8 tools/package_deb.py clean

Contrato e limites: docs/arquitetura/ond07/07-T2-deb.md. A verificação roda em contêineres Ubuntu descartáveis. Sem systemd
como PID 1 o ciclo de vida do serviço é exercitado com um `systemctl` de mentira (stub que registra as chamadas): o que ele
prova (e o que não) está no documento.
"""
from __future__ import annotations

import argparse
import re
import shutil
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_common as C  # noqa: E402
from package_common import WORK, Report, podman, text  # noqa: E402

DEB_VERSION = "0.1.0-1"
DEB_VERSION_NEXT = "0.1.1-1"
DEBS = WORK / "debs"
PREFIX = "tarantula-pkg-"
BUILD_ARGS = ["--build-arg", "BUILD_IMAGE=localhost/tarantula-build:0.1.0", "--build-arg", "WEB_APP_IMAGE=localhost/tarantula-web-app:0.1.0"]


def build(version: str, touch_server_env: bool = False) -> Path:
    """Gera os três .deb em DEBS/<versão>. `touch_server_env` muda o conffile do SERVER (para provar a preservação no upgrade)."""
    ctx = WORK / "ctx-deb"
    C.clean(ctx)
    C.copy_packaging(ctx)
    if touch_server_env:
        env = ctx / "packaging/deb/server/server.env"
        env.write_text(env.read_text(encoding="utf-8") + "# padrão novo desta versão do pacote\n", encoding="utf-8")
    image = f"localhost/{PREFIX}debs:{version}"
    log = WORK / f"build-deb-{version}.log"
    code = C.subprocess.run(["podman", "build", "--pull=never", "--target", "dist", "-f", str(ctx / "packaging/deb/Containerfile"),
                             *BUILD_ARGS, "--build-arg", f"DEB_VERSION={version}", "-t", image, str(ctx)],
                            stdout=log.open("wb"), stderr=C.subprocess.STDOUT).returncode
    if code != 0:
        sys.exit(f"falha ao montar os .deb; veja {log}\n{log.read_text(errors='replace')[-3000:]}")
    destination = DEBS / version
    shutil.rmtree(destination, ignore_errors=True)
    destination.mkdir(parents=True)
    name = f"{PREFIX}debcopy"
    podman("rm", "-f", "-v", name, check=False)
    podman("create", "--name", name, image, "/nonexistent")
    try:
        podman("cp", f"{name}:/.", str(destination))
    finally:
        podman("rm", "-f", "-v", name, check=False)
        podman("rmi", "-f", image, check=False)
    print(f"{version}: {', '.join(sorted(p.name for p in destination.glob('*.deb')))}", flush=True)
    return destination


# --------------------------------------------------------------------------------------------------------
# Verificação em contêineres Ubuntu
# --------------------------------------------------------------------------------------------------------

STUB_SYSTEMCTL = r"""#!/bin/sh
# systemctl de mentira: registra a chamada; `is-active` responde conforme /tmp/svc-active (existir = ativo).
echo "$*" >> /tmp/systemctl.log
case "$1" in is-active) [ -e /tmp/svc-active ]; exit ;; esac
exit 0
"""


class Box:
    """Contêiner Ubuntu descartável (root, como numa instalação de pacote) onde os .deb são exercitados."""

    def __init__(self, release: str, debs: dict[str, Path]) -> None:
        self.name = f"{PREFIX}ubuntu{release.replace('.', '')}"
        self.release = release
        podman("rm", "-f", "-v", self.name, check=False)
        podman("run", "-d", "--name", self.name, "--pull=never", f"docker.io/library/ubuntu:{release}", "sleep", "infinity")
        for version, folder in debs.items():
            podman("exec", self.name, "mkdir", "-p", f"/debs/{version}")
            for deb in folder.glob("*.deb"):
                podman("cp", str(deb), f"{self.name}:/debs/{version}/{deb.name}")

    def sh(self, script: str, check: bool = False, timeout: int = 900) -> tuple[int, str]:
        result = podman("exec", self.name, "sh", "-c", script, check=check, timeout=timeout)
        return result.returncode, text(result)

    def stub_systemctl(self) -> None:
        self.sh("mkdir -p /run/systemd/system /usr/local/bin")
        podman("exec", "-i", self.name, "sh", "-c", "cat > /usr/local/bin/systemctl && chmod 755 /usr/local/bin/systemctl",
               input=STUB_SYSTEMCTL.encode())

    def close(self) -> None:
        podman("rm", "-f", "-v", self.name, check=False)


def deb(version: str, package: str, arch: str = "amd64") -> str:
    return f"/debs/{version}/{package}_{version}_{arch}.deb"


def stat(box: Box, path: str) -> str:
    return box.sh(f"stat -c '%U:%G %a' {path} 2>&1")[1].strip()


def verify_server_agent(report: Report, release: str, debs: dict[str, Path]) -> None:
    box = Box(release, debs)
    tag = f"[ubuntu {release}]"
    v1, v2 = DEB_VERSION, DEB_VERSION_NEXT
    try:
        box.stub_systemctl()
        box.sh("apt-get update -qq >/dev/null 2>&1")
        # O AGENT depende de systemd (credenciais cifradas): o apt o traz, e com ele o `systemd-analyze` usado adiante.
        code, out = box.sh(f"apt-get install -y --no-install-recommends {deb(v1, 'tarantula-server')} {deb(v1, 'tarantula-agent', 'amd64')} 2>&1 | tail -5", timeout=1500)
        installed = box.sh("dpkg-query -W -f='${Status} ${Version}\\n' tarantula-server tarantula-agent")[1]
        report.check(f"{tag} instala os dois pacotes (apt, dependências satisfeitas)", installed.count("install ok installed") == 2, out + installed)
        # --- usuário, diretórios e permissões ---
        passwd = box.sh("getent passwd tarantula-server tarantula-agent")[1]
        report.check(f"{tag} usuários de sistema sem login e sem shell (/usr/sbin/nologin)",
                     passwd.count("/usr/sbin/nologin") == 2 and all(int(line.split(':')[2]) < 1000 for line in passwd.strip().splitlines()), passwd)
        report.check(f"{tag} /var/lib/tarantula-server 0750 tarantula-server; artifacts e data separados, mesmo dono e modo",
                     all(stat(box, p) == "tarantula-server:tarantula-server 750" for p in
                         ("/var/lib/tarantula-server", "/var/lib/tarantula-server/artifacts", "/var/lib/tarantula-server/data")),
                     stat(box, "/var/lib/tarantula-server"))
        report.check(f"{tag} /etc/tarantula-server 0750 root:tarantula-server e secrets/ 0750 root:tarantula-server",
                     stat(box, "/etc/tarantula-server") == "root:tarantula-server 750" and stat(box, "/etc/tarantula-server/secrets") == "root:tarantula-server 750",
                     stat(box, "/etc/tarantula-server") + " | " + stat(box, "/etc/tarantula-server/secrets"))
        report.check(f"{tag} estado do AGENT 0700 tarantula-agent (o AGENT recusa qualquer acesso de grupo/outros)",
                     stat(box, "/var/lib/tarantula-agent") == "tarantula-agent:tarantula-agent 700", stat(box, "/var/lib/tarantula-agent"))
        report.check(f"{tag} binários e unidades pertencem ao root e ninguém os escreve",
                     all(stat(box, p) in ("root:root 755", "root:root 644") for p in (
                         "/usr/bin/tarantula-server", "/usr/bin/tarantula", "/usr/bin/tarantula-agent", "/usr/lib/tarantula-server/entrypoint.sh",
                         "/usr/lib/systemd/system/tarantula-server.service", "/usr/lib/systemd/system/tarantula-agent.service")))
        conf = box.sh("dpkg-query -W -f='${Conffiles}\\n' tarantula-server tarantula-agent")[1]
        report.check(f"{tag} arquivos de configuração marcados como conffiles",
                     "/etc/tarantula-server/server.env" in conf and "/etc/tarantula-agent/agent.toml" in conf, conf)
        started = box.sh("cat /tmp/systemctl.log 2>/dev/null")[1]
        report.check(f"{tag} a instalação não habilita nem inicia nada (só daemon-reload)",
                     not re.search(r"\b(enable|start|restart|try-restart)\b", started), started)
        # --- binários rodam (glibc da matriz) e falham fechado sem configuração ---
        code, out = box.sh("runuser -u tarantula-server -- /usr/bin/tarantula-server config check 2>&1")
        report.check(f"{tag} tarantula-server roda como o usuário do serviço e `config check` falha fechado sem configuração (saída 4)",
                     code == 4 and "[fail] database_url" in out, f"{code}: {out[-300:]}")
        key = "0123456789abcdef" * 4
        code, out = box.sh(
            "runuser -u tarantula-server -- env TARANTULA_DATABASE_URL=postgres://u:p@127.0.0.1/db TARANTULA_TOTP_KEY=" + key
            + " TARANTULA_PASSWORD_BLOCKLIST_PATH=/tmp/x TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY=" + key
            + " /usr/bin/tarantula-server config check 2>&1")
        report.check(f"{tag} controle positivo: com a configuração mínima o mesmo `config check` sai 0", code == 0, f"{code}: {out[-300:]}")
        code, out = box.sh("runuser -u tarantula-agent -- /usr/bin/tarantula-agent check --config /etc/tarantula-agent/agent.toml 2>&1")
        report.check(f"{tag} tarantula-agent roda e o modelo de configuração é recusado de propósito (saída 3)", code == 3, f"{code}: {out[-300:]}")
        # --- segredos por arquivo: o grupo do serviço lê, os outros não ---
        box.sh("printf 'postgres://u:p@127.0.0.1/db' > /etc/tarantula-server/secrets/database_url; "
               f"printf '{key}' > /etc/tarantula-server/secrets/totp_key; printf '{key}' > /etc/tarantula-server/secrets/blocklist_key; "
               "chown root:tarantula-server /etc/tarantula-server/secrets/*; chmod 0640 /etc/tarantula-server/secrets/*")
        code, out = box.sh(
            "runuser -u tarantula-server -- env 'TARANTULA_SECRET_ENV=TARANTULA_DATABASE_URL TARANTULA_TOTP_KEY' "
            "TARANTULA_DATABASE_URL_FILE=/etc/tarantula-server/secrets/database_url TARANTULA_TOTP_KEY_FILE=/etc/tarantula-server/secrets/totp_key "
            f"TARANTULA_PASSWORD_BLOCKLIST_PATH=/tmp/x TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY={key} "
            "/usr/lib/tarantula-server/entrypoint.sh /usr/bin/tarantula-server config check 2>&1")
        report.check(f"{tag} o entrypoint do pacote lê os segredos por arquivo como o usuário do serviço (config check sai 0)", code == 0, f"{code}: {out[-300:]}")
        code, out = box.sh("runuser -u nobody -- cat /etc/tarantula-server/secrets/totp_key 2>&1")
        report.check(f"{tag} outro usuário NÃO lê os segredos (permissão negada)", code != 0 and "Permission denied" in out, f"{code}: {out}")
        # --- ciclo de vida ---
        box.sh("echo DADO > /var/lib/tarantula-server/artifacts/marker; echo DADO > /var/lib/tarantula-server/data/marker; "
               "echo SPOOL > /var/lib/tarantula-agent/marker; echo '# EDICAO-DO-ADMIN' >> /etc/tarantula-server/server.env; "
               "echo '# EDICAO-DO-ADMIN' >> /etc/tarantula-agent/agent.toml; touch /tmp/svc-active; : > /tmp/systemctl.log")
        alive = lambda: box.sh("cat /var/lib/tarantula-server/artifacts/marker /var/lib/tarantula-server/data/marker "  # noqa: E731
                               "/var/lib/tarantula-agent/marker /etc/tarantula-server/secrets/totp_key >/dev/null 2>&1 && "
                               "getent passwd tarantula-server tarantula-agent >/dev/null && echo SIM")[1].strip() == "SIM"
        code, out = box.sh("dpkg -r tarantula-server tarantula-agent 2>&1 | tail -4")
        gone = box.sh("ls /usr/bin/tarantula-server /usr/bin/tarantula-agent /usr/lib/systemd/system/tarantula-server.service 2>&1")[1]
        stops = box.sh("cat /tmp/systemctl.log")[1]
        report.check(f"{tag} `remove` retira binários e unidade, PARA o serviço (prerm) e NÃO apaga dados, segredos, spool nem usuário",
                     alive() and gone.count("No such file") == 3 and "stop tarantula-server.service" in stops and "stop tarantula-agent.service" in stops,
                     f"{out} | {gone} | {stops}")
        report.check(f"{tag} `remove` mantém os conffiles com as edições do administrador",
                     "EDICAO-DO-ADMIN" in box.sh("cat /etc/tarantula-server/server.env /etc/tarantula-agent/agent.toml")[1])
        code, out = box.sh(f"dpkg -i {deb(v1, 'tarantula-server')} {deb(v1, 'tarantula-agent')} 2>&1 | tail -3")
        report.check(f"{tag} reinstalar após `remove` preserva dados e edições (nada recriado por cima)", alive() and
                     "EDICAO-DO-ADMIN" in box.sh("cat /etc/tarantula-server/server.env")[1], out)
        # upgrade: o pacote novo traz outro server.env; --force-confold mantém o do administrador. O serviço (ativo) é parado e NÃO reiniciado.
        box.sh(": > /tmp/systemctl.log; touch /tmp/svc-active")
        code, out = box.sh(f"dpkg -i --force-confold {deb(v2, 'tarantula-server')} {deb(v2, 'tarantula-agent')} 2>&1")
        calls = box.sh("cat /tmp/systemctl.log")[1]
        version = box.sh("dpkg-query -W -f='${Version}' tarantula-server")[1].strip()
        report.check(f"{tag} upgrade para {v2}: versão nova, dados/segredos/spool e edição do administrador preservados", version == v2 and alive()
                     and "EDICAO-DO-ADMIN" in box.sh("cat /etc/tarantula-server/server.env")[1]
                     and "padrão novo desta versão" not in box.sh("cat /etc/tarantula-server/server.env")[1], f"{version} {out}")
        report.check(f"{tag} upgrade: o serviço é parado, NUNCA reiniciado nem habilitado pelo pacote (migração é do operador)",
                     "stop tarantula-server.service" in calls and not re.search(r"\b(start|restart|try-restart|enable)\b", calls) and "tarantula-server migrate" in out,
                     calls + out)
        # purge sem a variável: configuração do pacote some; dados, segredos, spool e usuário ficam.
        code, out = box.sh("dpkg -P tarantula-server tarantula-agent 2>&1 | tail -6")
        report.check(f"{tag} `purge` SEM TARANTULA_PURGE_DATA remove a configuração do pacote mas mantém dados, segredos, spool e usuários",
                     alive() and "No such file" in box.sh("ls /etc/tarantula-server/server.env /etc/tarantula-agent/agent.toml 2>&1")[1]
                     and "MANTIDOS" in out, out)
        # purge explícito: apaga tudo, inclusive usuário.
        box.sh(f"dpkg -i {deb(v1, 'tarantula-server')} {deb(v1, 'tarantula-agent')} >/dev/null 2>&1")
        code, out = box.sh("TARANTULA_PURGE_DATA=yes dpkg -P tarantula-server tarantula-agent 2>&1 | tail -4")
        left = box.sh("ls -d /var/lib/tarantula-server /var/lib/tarantula-agent /etc/tarantula-server /etc/tarantula-agent 2>&1; "
                      "getent passwd tarantula-server tarantula-agent; getent group tarantula-server tarantula-agent")[1]
        report.check(f"{tag} `purge` COM TARANTULA_PURGE_DATA=yes apaga dados, segredos, configuração e usuários", left.count("No such file") == 4
                     and "tarantula-server:" not in left.replace("No such file or directory", "") and "tarantula-agent:" not in left.replace("No such file or directory", ""),
                     left)
        # --- unidades systemd ---
        code, out = box.sh("dpkg -i " + deb(v1, "tarantula-server") + " " + deb(v1, "tarantula-agent") + " >/dev/null 2>&1; "
                           "systemd-analyze verify /usr/lib/systemd/system/tarantula-server.service /usr/lib/systemd/system/tarantula-agent.service 2>&1; echo SAIDA=$?")
        print(f"INFO  {tag} systemd-analyze verify: {out.strip()[-600:]}", flush=True)
        verify_lines = [line for line in out.splitlines() if line and not line.startswith(("Setting up", "Processing", "Unpacking", "Preparing", "Selecting", "(Reading", "Get:", "Fetched"))]
        report.check(f"{tag} `systemd-analyze verify` aceita as duas unidades (systemd {box.sh('systemd-analyze --version | head -1 | cut -d\" \" -f2')[1].strip() or '?'})",
                     "SAIDA=0" in out and not any(re.search(r"(unknown|invalid|not found|failed|error)", line, re.I) for line in verify_lines
                                                  if not line.startswith("SAIDA=")), out[-600:])
        bad = box.sh("sed 's|^ExecStart=/usr/lib/tarantula-server/entrypoint.sh|ExecStart=entrypoint.sh|' /usr/lib/systemd/system/tarantula-server.service > /tmp/bad.service; "
                     "systemd-analyze verify /tmp/bad.service >/dev/null 2>&1; echo $?")[1].strip()
        report.check(f"{tag} controle positivo do verificador: uma unidade com ExecStart relativo é recusada (saída {bad} != 0)", bad not in ("0", ""), bad)
        sec = box.sh("systemd-analyze security --offline=true --no-pager tarantula-server.service tarantula-agent.service 2>&1 | grep -E 'Overall|tarantula' | head -6")[1]
        print(f"INFO  {tag} systemd-analyze security (offline): {sec.strip()}", flush=True)
    finally:
        box.close()


def verify_web(report: Report, release: str, debs: dict[str, Path]) -> None:
    box = Box(release, debs)
    tag = f"[ubuntu {release}]"
    v1 = DEB_VERSION
    path = deb(v1, "tarantula-web", "all")
    try:
        box.sh("apt-get update -qq >/dev/null 2>&1")
        code, out = box.sh(f"apt-get install -y --no-install-recommends {path} 2>&1 | tail -6", timeout=1500)
        installed = "install ok installed" in box.sh("dpkg-query -W -f='${Status}' tarantula-web")[1]
        if release == "24.04":
            report.check(f"{tag} tarantula-web NÃO é instalável (as dependências travadas exigem PHP >= 8.4.1; o Ubuntu traz 8.3): apt recusa e nada fica instalado",
                         not installed and "php-fpm" in out, out)
            return
        report.check(f"{tag} tarantula-web instala com nginx e php-fpm do Ubuntu (apt resolve as dependências)", installed, out)
        report.check(f"{tag} aplicação somente leitura (root) e .env é link para o conffile",
                     stat(box, "/usr/share/tarantula-web/artisan") == "root:root 644"
                     and box.sh("readlink /usr/share/tarantula-web/.env")[1].strip() == "/etc/tarantula-web/web.env")
        report.check(f"{tag} web.env root:www-data 0640 (guarda a APP_KEY) e estado 0750 www-data",
                     stat(box, "/etc/tarantula-web/web.env") == "root:www-data 640" and stat(box, "/var/lib/tarantula-web") == "www-data:www-data 750",
                     stat(box, "/etc/tarantula-web/web.env") + " | " + stat(box, "/var/lib/tarantula-web"))
        tables = box.sh("php -r '$d=new PDO(\"sqlite:/var/lib/tarantula-web/database.sqlite\"); echo implode(\",\", $d->query(\"select name from sqlite_master where type=\\\"table\\\"\")->fetchAll(PDO::FETCH_COLUMN));'")[1]
        report.check(f"{tag} o postinst migrou o SQLite local da WEB (sessões/cache/jobs)", "sessions" in tables and "migrations" in tables, tables)
        conf = box.sh("dpkg-query -W -f='${Conffiles}\\n' tarantula-web")[1]
        report.check(f"{tag} web.env e o site nginx marcados como conffiles", "/etc/tarantula-web/web.env" in conf and "tarantula-web" in conf and "sites-available" in conf, conf)
        # Servidor real: nginx + php-fpm do Ubuntu, sem systemd.
        box.sh("apt-get install -y --no-install-recommends curl >/dev/null 2>&1; ln -s /etc/nginx/sites-available/tarantula-web /etc/nginx/sites-enabled/tarantula-web; "
               "rm -f /etc/nginx/sites-enabled/default; mkdir -p /run/php; "
               "for f in /usr/sbin/php-fpm*; do $f --daemonize; done; sleep 2; "
               # Sem systemd, o ExecStartPost do php-fpm do Ubuntu (que cria o link php-fpm.sock) é chamado à mão.
               "v=$(php -r 'echo PHP_MAJOR_VERSION.PHP_MINOR_VERSION;'); "
               "/usr/lib/php/php-fpm-socket-helper install /run/php/php-fpm.sock /etc/php/$(php -r 'echo PHP_MAJOR_VERSION.\".\".PHP_MINOR_VERSION;')/fpm/pool.d/www.conf $v; ls /run/php")
        code, out = box.sh("nginx -t 2>&1")
        report.check(f"{tag} `nginx -t` aceita o site do pacote (e o soquete php-fpm.sock existe)", code == 0 and "php-fpm.sock" in box.sh("ls /run/php")[1], out + box.sh("ls /run/php")[1])
        box.sh("nginx")
        time.sleep(2)
        status = box.sh("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8081/up")[1].strip()
        report.check(f"{tag} controle negativo: sem APP_KEY a aplicação NÃO serve (falha fechada, 500)", status == "500", status)
        box.sh("sed -i \"s|^APP_KEY=.*|APP_KEY=base64:$(head -c 32 /dev/urandom | base64)|\" /etc/tarantula-web/web.env")
        status = box.sh("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8081/up")[1].strip()
        report.check(f"{tag} com APP_KEY, /up responde 200 (PHP do Ubuntu {box.sh('php -r \"echo PHP_VERSION;\"')[1].strip()}, aplicação em /usr/share, estado em /var/lib)", status == "200", status)
        headers = box.sh("curl -s -D - -o /dev/null http://127.0.0.1:8081/login")[1].lower()
        report.check(f"{tag} a aplicação envia CSP, X-Frame-Options e nosniff por trás do nginx do pacote",
                     "content-security-policy:" in headers and "x-frame-options: deny" in headers and "x-content-type-options: nosniff" in headers, headers[-500:])
        leaks = box.sh("for p in composer.json .env artisan; do curl -s -o /dev/null -w '%{http_code} ' http://127.0.0.1:8081/$p; done")[1]
        report.check(f"{tag} composer.json, .env e artisan não são servidos", "200" not in leaks, leaks)
        # Ciclo de vida: remove não apaga o estado; purge sem a variável também não.
        box.sh("echo DADO > /var/lib/tarantula-web/storage/marker; echo '# EDICAO-DO-ADMIN' >> /etc/tarantula-web/web.env")
        box.sh("dpkg -r tarantula-web >/dev/null 2>&1")
        report.check(f"{tag} `remove` retira o app e mantém estado e web.env editado",
                     "DADO" in box.sh("cat /var/lib/tarantula-web/storage/marker")[1] and "EDICAO-DO-ADMIN" in box.sh("cat /etc/tarantula-web/web.env")[1]
                     and "No such file" in box.sh("ls /usr/share/tarantula-web 2>&1")[1])
        code, out = box.sh("dpkg -P tarantula-web 2>&1 | tail -3")
        report.check(f"{tag} `purge` sem TARANTULA_PURGE_DATA mantém o estado local; com ele apaga",
                     "DADO" in box.sh("cat /var/lib/tarantula-web/storage/marker")[1], out)
        box.sh(f"dpkg -i {path} >/dev/null 2>&1; TARANTULA_PURGE_DATA=yes dpkg -P tarantula-web >/dev/null 2>&1")
        report.check(f"{tag} `purge` com TARANTULA_PURGE_DATA=yes apaga o estado local", "No such file" in box.sh("ls /var/lib/tarantula-web 2>&1")[1])
    finally:
        box.close()


def verify_systemd(report: Report, release: str, debs: dict[str, Path]) -> None:
    """SERVER sob um systemd REAL (PID 1 num contêiner Podman) com PostgreSQL do próprio Ubuntu: a unidade sobe sandboxada, reinicia
    depois de um kill -9, é parada (e não reiniciada) no upgrade e falha fechada sem segredo."""
    tag = f"[ubuntu {release} + systemd real]"
    base, image, name = f"{PREFIX}sdbase", f"localhost/{PREFIX}sd:{release}", f"{PREFIX}sd"
    for old in (base, name):
        podman("rm", "-f", "-v", old, check=False)
    if podman("image", "exists", image, check=False).returncode != 0:
        podman("run", "-d", "--name", base, "--pull=never", f"docker.io/library/ubuntu:{release}", "sleep", "infinity")
        podman("exec", base, "sh", "-c", "apt-get update -qq >/dev/null 2>&1; apt-get install -y -qq --no-install-recommends systemd systemd-sysv dbus "
               "postgresql curl openssl ca-certificates >/dev/null 2>&1", timeout=1800)
        podman("commit", "-q", base, image)
        podman("rm", "-f", "-v", base, check=False)
    # SYS_ADMIN e SYS_PTRACE só neste contêiner de teste (descartável): sem SYS_ADMIN o systemd não cria os espaços de montagem e IGNORA em
    # silêncio ProtectSystem/PrivateTmp; sem SYS_PTRACE o root do teste não lê o mountinfo do serviço. O serviço em si não os recebe.
    podman("run", "-d", "--name", name, "--systemd=always", "--cap-add", "SYS_ADMIN", "--cap-add", "SYS_PTRACE", "--pull=never", image, "/sbin/init")
    try:
        def sh(script: str, timeout: int = 300) -> tuple[int, str]:
            result = podman("exec", name, "sh", "-c", script, check=False, timeout=timeout)
            return result.returncode, text(result)

        for _ in range(30):
            state = sh("systemctl is-system-running")[1].strip()
            if state in ("running", "degraded"):
                break
            time.sleep(2)
        report.check(f"{tag} systemd é o PID 1 do contêiner ({state})", state in ("running", "degraded"), state)
        for version, folder in debs.items():
            podman("exec", name, "mkdir", "-p", f"/debs/{version}")
            for file in folder.glob("*.deb"):
                podman("cp", str(file), f"{name}:/debs/{version}/{file.name}")
        code, out = sh(f"apt-get install -y --no-install-recommends {deb(DEB_VERSION, 'tarantula-server')} {deb(DEB_VERSION, 'tarantula-agent')} 2>&1 | tail -3")
        # PostgreSQL do Ubuntu: papéis e banco como o postgres-init.sh do exemplo de composição.
        sql = ("CREATE ROLE tarantula_runtime NOLOGIN; CREATE ROLE tarantula_recovery NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS; "
               "CREATE ROLE tarantula_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD 'ownerpw'; "
               "CREATE ROLE tarantula_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD 'apppw' IN ROLE tarantula_runtime; "
               "CREATE DATABASE tarantula OWNER tarantula_owner; GRANT CREATE, CONNECT ON DATABASE tarantula TO tarantula_owner;")
        for _ in range(30):
            if sh("pg_lsclusters | grep -q online")[0] == 0:
                break
            time.sleep(2)
        podman("exec", "-i", name, "sh", "-c", "cat > /tmp/init.sql", input=sql.replace("; ", ";" + chr(10)).encode())
        code, out = sh("runuser -u postgres -- psql -v ON_ERROR_STOP=1 -q -f /tmp/init.sql 2>&1")
        report.check(f"{tag} PostgreSQL do Ubuntu provisionado (papéis do SERVER, sem BYPASSRLS)", code == 0, out)
        key = "0123456789abcdef" * 4
        pub = sh("cd /var/lib/tarantula-server/data && mkdir -p blocklist && cd blocklist && printf '%s\\n' \"$(printf 'x' | sha256sum | cut -d' ' -f1)\" > passwords.txt && "
                 "openssl genpkey -algorithm ed25519 -out /tmp/k.pem 2>/dev/null && openssl pkeyutl -sign -inkey /tmp/k.pem -rawin -in passwords.txt -out passwords.txt.sig && "
                 "chown -R tarantula-server:tarantula-server . && printf 'PUBKEY=%s' \"$(openssl pkey -in /tmp/k.pem -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \\n')\"")[1]
        pubkey = re.search(r"PUBKEY=([0-9a-f]{64})", pub)
        sh("printf 'postgres://tarantula_app:apppw@127.0.0.1:5432/tarantula' > /etc/tarantula-server/secrets/database_url; "
           f"printf '{key}' > /etc/tarantula-server/secrets/totp_key; chown root:tarantula-server /etc/tarantula-server/secrets/*; chmod 0640 /etc/tarantula-server/secrets/*")
        sh("printf '%s\\n' 'TARANTULA_DATABASE_URL_FILE=/etc/tarantula-server/secrets/database_url' 'TARANTULA_TOTP_KEY_FILE=/etc/tarantula-server/secrets/totp_key' "
           "'TARANTULA_PASSWORD_BLOCKLIST_PATH=/var/lib/tarantula-server/data/blocklist/passwords.txt' "
           f"'TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY={pubkey.group(1) if pubkey else ''}' >> /etc/tarantula-server/server.env")
        # Antes de migrar: o serviço falha fechado? (ExecStartPre `config check` passa, mas o banco ainda não tem o schema: o `serve` pode subir
        # ou não; o que importa é o caminho de migração abaixo, a credencial do DONO só no comando do operador.)
        code, out = sh("TARANTULA_MIGRATION_DATABASE_URL=postgres://tarantula_owner:ownerpw@127.0.0.1:5432/tarantula /usr/bin/tarantula-server migrate 2>&1 | tail -2")
        report.check(f"{tag} `tarantula-server migrate` (credencial do dono, rodada pelo operador) aplica as migrações", code == 0 and "up to date" in out, out)
        code, out = sh("systemctl start tarantula-server 2>&1; sleep 3; systemctl is-active tarantula-server")
        active = out.strip().splitlines()[-1] == "active" if out.strip() else False
        report.check(f"{tag} `systemctl start`: a unidade sobe SANDBOXADA e fica ativa", active, out + sh("journalctl -u tarantula-server --no-pager | tail -15")[1])
        if not active:
            return
        ready = ""
        for _ in range(20):
            ready = sh("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8080/healthz/ready")[1].strip()
            if ready == "200":
                break
            time.sleep(1)
        report.check(f"{tag} /healthz/ready = 200 com o PostgreSQL do Ubuntu", ready == "200", ready)
        pid = sh("systemctl show -p MainPID --value tarantula-server")[1].strip()
        proc = sh(f"ps -o user= -p {pid}; grep -E '^(NoNewPrivs|Seccomp|CapEff):' /proc/{pid}/status")[1]
        report.check(f"{tag} o serviço roda como tarantula-server, NoNewPrivs=1, Seccomp ativo e sem capacidades (CapEff=0)",
                     "tarantula-server" in proc and re.search(r"NoNewPrivs:\s*1", proc) and re.search(r"Seccomp:\s*2", proc)
                     and re.search(r"CapEff:\s*0+$", proc, re.M), proc)
        # O que o systemd CARREGOU (não o efeito): NoNewPrivs=1 também sai de SystemCallFilter/MemoryDenyWriteExecute, então só a propriedade
        # configurada distingue "NoNewPrivileges=yes" de uma unidade que o perdeu (mutação M6, sobrevivente do primeiro rascunho).
        props = dict(line.split("=", 1) for line in sh("systemctl show tarantula-server -p NoNewPrivileges -p ProtectSystem -p ProtectHome -p PrivateTmp "
                                                      "-p PrivateDevices -p MemoryDenyWriteExecute -p RestrictSUIDSGID -p LockPersonality -p ProtectKernelModules")[1].split())
        expected = {"NoNewPrivileges": "yes", "ProtectSystem": "strict", "ProtectHome": "yes", "PrivateTmp": "yes", "PrivateDevices": "yes",
                    "MemoryDenyWriteExecute": "yes", "RestrictSUIDSGID": "yes", "LockPersonality": "yes", "ProtectKernelModules": "yes"}
        report.check(f"{tag} o systemd carregou as diretivas de sandbox da unidade (propriedades configuradas, não só o efeito)", props == expected, str(props))

        def flags(process: str, mountpoint: str) -> str:  # opções do ponto de montagem visto POR esse processo
            line = sh(f"awk '$5 == \"{mountpoint}\" {{print $6}}' /proc/{process}/mountinfo | tail -1")[1].strip()
            return line
        root_service, state_service, root_init = flags(pid, "/"), flags(pid, "/var/lib/tarantula-server"), flags("1", "/")
        report.check(f"{tag} ProtectSystem=strict de fato: o serviço vê `/` somente leitura e só o estado gravável (controle: o PID 1 vê `/` gravável)",
                     root_service.startswith("ro") and state_service.startswith("rw") and root_init.startswith("rw"), f"/={root_service} estado={state_service} pid1:/={root_init}")
        # Reinício: kill -9 no processo principal; Restart=on-failure (RestartSec=5) traz outro.
        sh(f"kill -9 {pid}")
        new = ""
        for _ in range(20):
            time.sleep(1)
            new = sh("systemctl show -p MainPID --value tarantula-server; systemctl is-active tarantula-server")[1].split()
            if len(new) == 2 and new[1] == "active" and new[0] not in ("0", pid):
                break
        report.check(f"{tag} reinício: depois de kill -9 o systemd sobe um processo novo (Restart=on-failure)", len(new) == 2 and new[1] == "active" and new[0] != pid, str(new))
        # Upgrade: serviço ativo é PARADO e não volta sozinho; dados ficam.
        sh("echo DADO > /var/lib/tarantula-server/artifacts/marker")
        code, out = sh(f"dpkg -i --force-confold {deb(DEB_VERSION_NEXT, 'tarantula-server')} 2>&1 | tail -4")
        state = sh("sleep 6; systemctl is-active tarantula-server")[1].strip()
        report.check(f"{tag} upgrade com o serviço ativo: fica PARADO (não reiniciado pelo pacote) e o dado persiste", state == "inactive"
                     and "DADO" in sh("cat /var/lib/tarantula-server/artifacts/marker")[1], f"{state} {out}")
        sh("systemctl start tarantula-server; sleep 3")
        report.check(f"{tag} depois do upgrade o operador inicia e o serviço volta com os mesmos dados", sh("systemctl is-active tarantula-server")[1].strip() == "active")
        # Falha fechada: sem o segredo a unidade NÃO sobe e não entra em laço.
        sh("systemctl stop tarantula-server; mv /etc/tarantula-server/secrets/totp_key /tmp/totp_key.bak; systemctl reset-failed tarantula-server")
        sh("systemctl start tarantula-server 2>&1")
        states, final = [], ""
        for _ in range(40):  # Restart=on-failure + StartLimitBurst=5 em 300 s: o laço para sozinho em ~30 s
            states.append(sh("systemctl is-active tarantula-server")[1].strip())
            final = sh("systemctl is-failed tarantula-server")[1].strip()
            if final == "failed":
                break
            time.sleep(2)
        report.check(f"{tag} sem o segredo a unidade falha fechada: nunca fica ativa e o limite de partida a deixa `failed` (sem laço infinito)",
                     "active" not in states and final == "failed", f"{sorted(set(states))} {final}")
        sh("mv /tmp/totp_key.bak /etc/tarantula-server/secrets/totp_key; systemctl reset-failed tarantula-server")
        # AGENT: o modelo de configuração impede a subida (código 3, sem laço de reinício).
        code, out = sh("systemctl start tarantula-agent 2>&1; sleep 2; systemctl is-active tarantula-agent; systemctl show -p NRestarts --value tarantula-agent")
        report.check(f"{tag} AGENT com o modelo de configuração/credencial ausente: não sobe e não reinicia em laço", "active" not in out.split() and out.split()[-1] == "0", out)
        # remove com o serviço ativo: para e remove; o dado fica.
        sh("systemctl start tarantula-server; sleep 3; dpkg -r tarantula-server >/dev/null 2>&1")
        report.check(f"{tag} `remove` com o serviço ativo: parado, unidade removida, dado e usuário mantidos",
                     sh("systemctl is-active tarantula-server")[1].strip() != "active" and "DADO" in sh("cat /var/lib/tarantula-server/artifacts/marker")[1]
                     and sh("getent passwd tarantula-server")[0] == 0)
    finally:
        podman("rm", "-f", "-v", name, check=False)


def clean() -> None:
    for kind, fmt, remove in ((["ps", "-a"], "{{.Names}}", ["rm", "-f", "-v"]),):
        for name in text(podman(*kind, "--format", fmt, check=False)).split():
            if name.startswith(PREFIX):
                podman(*remove, name, check=False)
    for release in ("24.04", "26.04"):
        podman("rmi", "-f", f"localhost/{PREFIX}sd:{release}", check=False)
    shutil.rmtree(WORK / "debs", ignore_errors=True)
    shutil.rmtree(WORK / "ctx-deb", ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["build", "verify", "clean"])
    parser.add_argument("--releases", default="24.04,26.04")
    parser.add_argument("--only", default="all", choices=["all", "server", "systemd", "web"])
    args = parser.parse_args()
    if shutil.which("podman") is None:
        sys.exit("IMPEDIDO: podman ausente")
    if args.command == "clean":
        clean()
        return 0
    if args.command == "build":
        build(DEB_VERSION)
        build(DEB_VERSION_NEXT, touch_server_env=True)
        return 0
    debs = {DEB_VERSION: DEBS / DEB_VERSION, DEB_VERSION_NEXT: DEBS / DEB_VERSION_NEXT}
    if not all(folder.is_dir() for folder in debs.values()):
        sys.exit("rode `package_deb.py build` antes")
    report = Report()
    for release in args.releases.split(","):
        if podman("image", "exists", f"docker.io/library/ubuntu:{release}", check=False).returncode != 0:
            report.check(f"[ubuntu {release}] imagem disponível localmente (NÃO executado se ausente)", False, "imagem ausente")
            continue
        if args.only in ("all", "server"):
            verify_server_agent(report, release, debs)
        if args.only in ("all", "systemd"):
            verify_systemd(report, release, debs)
        if args.only in ("all", "web"):
            verify_web(report, release, debs)
    report.summary()
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
