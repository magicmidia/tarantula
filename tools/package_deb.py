"""Pacotes .deb do SERVER, do AGENT e da WEB (07-T2): construção e verificação. Só biblioteca padrão + Podman.

    python -X utf8 tools/package_deb.py build                           # exige `package_oci.py build` antes (binários e app da WEB)
    python -X utf8 tools/package_deb.py verify [--releases 24.04,26.04]
    python -X utf8 tools/package_deb.py verify --only static           # só texto, sem Podman: o site nginx e o proxy do terminal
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

DEB_VERSION = "0.9.0~dev-1"
DEB_VERSION_NEXT = "0.1.1-1"
DEBS = WORK / "debs"
PREFIX = "tarantula-pkg-"
BUILD_ARGS = ["--build-arg", "BUILD_IMAGE=localhost/tarantula-build:0.1.0", "--build-arg", "WEB_APP_IMAGE=localhost/tarantula-web-app:0.1.0"]


def build(version: str, touch_server_env: bool = False) -> Path:
    """Gera os três .deb em DEBS/<versão>. `touch_server_env` muda o conffile do SERVER (para provar a preservação no upgrade)."""
    ctx = WORK / "ctx-deb"
    C.clean(ctx)
    C.copy_packaging(ctx)
    # `tarantula config check` valida os nomes contra a lista de variáveis da documentação (única fonte): vai junto, com LF.
    C.lf_copy(C.ROOT / "docs/operacao/variaveis.json", ctx / "packaging/ops/variaveis.json")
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
# systemctl de mentira: registra a chamada; `is-active <unidade>` responde conforme /tmp/active.<unidade> (existir = ativo).
echo "$*" >> /tmp/systemctl.log
case "$1" in
    is-active) for last in "$@"; do :; done; [ -e "/tmp/active.$last" ]; exit ;;
    start) [ ! -e /tmp/fail-start ] || exit 1 ;;
esac
exit 0
"""


class Box:
    """Contêiner Ubuntu descartável (root, como numa instalação de pacote) onde os .deb são exercitados."""

    def __init__(self, release: str, debs: dict[str, Path]) -> None:
        self.name = f"{PREFIX}ubuntu{release.replace('.', '')}"
        self.release = release
        podman("rm", "-f", "-v", self.name, check=False)
        # SYS_PTRACE só neste contêiner de teste: sem ele o `userdel` não enxerga os processos do usuário (lê /proc/<pid>/root) e removeria um
        # usuário em uso sem recusar; o cenário "usuário em uso" do purge (D8) depende disso.
        podman("run", "-d", "--name", self.name, "--pull=never", "--cap-add", "SYS_PTRACE", f"docker.io/library/ubuntu:{release}", "sleep", "infinity")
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


def symlink_trap(box: Box, user: str, base: str, links: dict[str, str], action: str) -> tuple[str, str]:
    """A1: como o USUÁRIO DO SERVIÇO (o que um serviço comprometido faria), troca subdiretórios de `base` por symlinks para alvos do root;
    roda `action` (reinstalação como root: o postinst) e devolve (dono/modo dos alvos antes, depois). Igual = o root não os seguiu."""
    targets = sorted(set(links.values()))
    box.sh("mkdir -p /usr/local/sbin /etc/alvo-root && chown root:root /usr/local/sbin /etc/alvo-root && chmod 0755 /usr/local/sbin && "
           "chmod 0700 /etc/alvo-root && echo CONTEUDO > /etc/alvo-root/arquivo")
    snapshot = lambda: " | ".join(stat(box, t) for t in targets) + " | " + box.sh("cat /etc/alvo-root/arquivo 2>&1; ls /usr/local/sbin | wc -l")[1].strip()  # noqa: E731
    before = snapshot()
    for rel, target in links.items():
        code, out = box.sh(f"runuser -u {user} -- sh -c 'rm -rf {base}/{rel}; ln -s {target} {base}/{rel}'")
        if code != 0:
            return before, f"não consegui plantar o symlink ({rel}): {out}"
    code, out = box.sh(action)
    return before, snapshot() + ("" if code == 0 else f" | ação falhou ({code}): {out[-300:]}")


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
        # D2: o entrypoint empacotado (o mesmo script da imagem OCI) valida o nome antes do `eval` e recusa NOME_FILE vazio.
        code, out = box.sh("TARANTULA_SECRET_ENV='X};exit${IFS}7;:${Y' /usr/lib/tarantula-server/entrypoint.sh true 2>&1; echo RC=$?")
        code2, out2 = box.sh("TARANTULA_SECRET_ENV=TARANTULA_TOTP_KEY TARANTULA_TOTP_KEY_FILE= /usr/lib/tarantula-server/entrypoint.sh true 2>&1; echo RC=$?")
        report.check(f"{tag} D2: o entrypoint do pacote recusa nome inválido em TARANTULA_SECRET_ENV (sem injeção por eval) e NOME_FILE vazio (saída 64)",
                     "RC=64" in out and "RC=64" in out2, out + out2)
        # --- A1: o root não segue symlink plantado pelo usuário do serviço ---
        before, after = symlink_trap(box, "tarantula-server", "/var/lib/tarantula-server", {"artifacts": "/usr/local/sbin", "data": "/etc/alvo-root"},
                                     f"dpkg -i {deb(v1, 'tarantula-server')} 2>&1")
        report.check(f"{tag} A1: com `artifacts` e `data` trocados por symlinks (para /usr/local/sbin e /etc/alvo-root) o postinst NÃO muda dono/modo dos alvos",
                     before == after and "root:root 755" in before and "root:root 700" in before, f"antes={before} depois={after}")
        box.sh("runuser -u tarantula-server -- sh -c 'cd /var/lib/tarantula-server; rm -f artifacts data'; "
               f"dpkg -i {deb(v1, 'tarantula-server')} >/dev/null 2>&1")
        report.check(f"{tag} A1 (controle positivo): sem os symlinks o postinst recria `artifacts` e `data` com o dono e o modo certos",
                     all(stat(box, p) == "tarantula-server:tarantula-server 750" for p in ("/var/lib/tarantula-server/artifacts", "/var/lib/tarantula-server/data")))
        # --- ciclo de vida ---
        box.sh("echo DADO > /var/lib/tarantula-server/artifacts/marker; echo DADO > /var/lib/tarantula-server/data/marker; "
               "echo SPOOL > /var/lib/tarantula-agent/marker; echo '# EDICAO-DO-ADMIN' >> /etc/tarantula-server/server.env; "
               "echo '# EDICAO-DO-ADMIN' >> /etc/tarantula-agent/agent.toml; touch /tmp/active.tarantula-server.service /tmp/active.tarantula-agent.service; : > /tmp/systemctl.log")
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
        box.sh(": > /tmp/systemctl.log; touch /tmp/active.tarantula-server.service /tmp/active.tarantula-agent.service")
        code, out = box.sh(f"dpkg -i --force-confold {deb(v2, 'tarantula-server')} {deb(v2, 'tarantula-agent')} 2>&1")
        calls = box.sh("cat /tmp/systemctl.log")[1]
        version = box.sh("dpkg-query -W -f='${Version}' tarantula-server")[1].strip()
        report.check(f"{tag} upgrade para {v2}: versão nova, dados/segredos/spool e edição do administrador preservados", version == v2 and alive()
                     and "EDICAO-DO-ADMIN" in box.sh("cat /etc/tarantula-server/server.env")[1]
                     and "padrão novo desta versão" not in box.sh("cat /etc/tarantula-server/server.env")[1], f"{version} {out}")
        report.check(f"{tag} upgrade: o SERVER é parado, NUNCA reiniciado nem habilitado pelo pacote (migração é do operador; o aviso manda usar ARQUIVO, sem URL com senha)",
                     "stop tarantula-server.service" in calls and not re.search(r"\b(start|restart|try-restart|enable)\s+tarantula-server", calls)
                     and "TARANTULA_MIGRATION_DATABASE_URL_FILE" in out and "postgres://" not in out, calls + out)
        # D4 (DEC-014): o AGENT, ao contrário, volta se estava ativo; se estava parado, continua parado.
        report.check(f"{tag} D4: upgrade com o AGENT ativo: parado e RELIGADO pelo pacote (`start tarantula-agent.service`)",
                     "stop tarantula-agent.service" in calls and "start tarantula-agent.service" in calls
                     and calls.index("stop tarantula-agent.service") < calls.index("start tarantula-agent.service"), calls)
        box.sh(": > /tmp/systemctl.log; rm -f /tmp/active.*")
        code, out = box.sh(f"dpkg -i --force-confold {deb(v1, 'tarantula-server')} {deb(v1, 'tarantula-agent')} 2>&1")
        calls = box.sh("cat /tmp/systemctl.log")[1]
        report.check(f"{tag} D4 (controle): upgrade com o AGENT parado: continua parado (nenhum start)", code == 0 and not re.search(r"\bstart\b", calls), f"{code} {calls}")
        box.sh(": > /tmp/systemctl.log; touch /tmp/active.tarantula-agent.service /tmp/fail-start")
        code, out = box.sh(f"dpkg -i --force-confold {deb(v2, 'tarantula-server')} {deb(v2, 'tarantula-agent')} 2>&1")
        box.sh("rm -f /tmp/fail-start /tmp/active.*")
        report.check(f"{tag} D4: se o religamento do AGENT falhar, a atualização conclui (saída 0) e o aviso diz como ver o motivo",
                     code == 0 and "NÃO consegui religar" in out and "journalctl -u tarantula-agent" in out, f"{code} {out[-400:]}")
        # purge sem a variável: configuração do pacote some; dados, segredos, spool e usuário ficam.
        code, out = box.sh("dpkg -P tarantula-server tarantula-agent 2>&1 | tail -6")
        report.check(f"{tag} `purge` SEM TARANTULA_PURGE_DATA remove a configuração do pacote mas mantém dados, segredos, spool e usuários",
                     alive() and "No such file" in box.sh("ls /etc/tarantula-server/server.env /etc/tarantula-agent/agent.toml 2>&1")[1]
                     and "MANTIDOS" in out, out)
        # D8: o purge também remove os links de `systemctl enable` do operador (o dpkg não os conhece), só os do pacote.
        box.sh(f"dpkg -i {deb(v1, 'tarantula-server')} {deb(v1, 'tarantula-agent')} >/dev/null 2>&1; mkdir -p /etc/systemd/system/multi-user.target.wants; "
               "cd /etc/systemd/system/multi-user.target.wants && ln -sf /usr/lib/systemd/system/tarantula-server.service tarantula-server.service && "
               "ln -sf /usr/lib/systemd/system/tarantula-agent.service tarantula-agent.service && ln -sf /usr/lib/systemd/system/outro.service outro.service")
        links_before = box.sh("ls /etc/systemd/system/multi-user.target.wants")[1].split()
        box.sh("dpkg -P tarantula-server tarantula-agent >/dev/null 2>&1")
        links_after = box.sh("ls /etc/systemd/system/multi-user.target.wants")[1].split()
        report.check(f"{tag} D8: `purge` remove os links de enable do SERVER e do AGENT e deixa o de outro serviço (controle: existiam antes)",
                     {"tarantula-server.service", "tarantula-agent.service", "outro.service"} <= set(links_before)
                     and "outro.service" in links_after and not any(name.startswith("tarantula-") for name in links_after),
                     f"{links_before} -> {links_after}")
        # D8: usuário em uso (processo vivo) impede o userdel: o purge NÃO falha, avisa e mantém usuário e grupo; o agent (sem processo) sai inteiro.
        box.sh(f"dpkg -i {deb(v1, 'tarantula-server')} {deb(v1, 'tarantula-agent')} >/dev/null 2>&1")
        # O processo e o purge na MESMA chamada: o processo de uma chamada anterior não sobrevive ao fim da sessão do `exec`.
        code, out = box.sh("(setsid runuser -u tarantula-server -- sleep 600 >/dev/null 2>&1 &); sleep 1; pgrep -u tarantula-server sleep >/dev/null && echo PROCESSO-VIVO; "
                           "TARANTULA_PURGE_DATA=yes dpkg -P tarantula-server tarantula-agent 2>&1; echo RC=$?")
        kept = box.sh("getent passwd tarantula-server; getent group tarantula-server; getent passwd tarantula-agent; getent group tarantula-agent")[1]
        report.check(f"{tag} D8: `purge` com o usuário do SERVER em uso: conclui (RC=0), avisa, mantém usuário e grupo dele; apaga o estado e o AGENT inteiro",
                     "PROCESSO-VIVO" in out and "RC=0" in out and "o usuário não foi removido" in out and sum(line.startswith("tarantula-server:") for line in kept.splitlines()) == 2
                     and not any(line.startswith("tarantula-agent:") for line in kept.splitlines())
                     and "No such file" in box.sh("ls -d /var/lib/tarantula-server /var/lib/tarantula-agent 2>&1")[1], out[-500:] + kept)
        box.sh("pkill -u tarantula-server sleep; sleep 1; userdel tarantula-server 2>/dev/null; getent group tarantula-server >/dev/null && groupdel tarantula-server; true")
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
        report.check(f"{tag} D3: usuário próprio `tarantula-web` (sem login, uid de sistema); web.env root:tarantula-web 0640 (guarda a APP_KEY) e estado 0750 tarantula-web",
                     stat(box, "/etc/tarantula-web/web.env") == "root:tarantula-web 640" and stat(box, "/var/lib/tarantula-web") == "tarantula-web:tarantula-web 750"
                     and box.sh("getent passwd tarantula-web")[1].count("/usr/sbin/nologin") == 1,
                     stat(box, "/etc/tarantula-web/web.env") + " | " + stat(box, "/var/lib/tarantula-web"))
        before, after = symlink_trap(box, "tarantula-web", "/var/lib/tarantula-web", {"storage/logs": "/usr/local/sbin", "storage/framework/views": "/etc/alvo-root"},
                                     f"dpkg -i {path} 2>&1")
        report.check(f"{tag} A1: com `storage/logs` e `storage/framework/views` trocados por symlinks o postinst NÃO muda dono/modo dos alvos",
                     before == after and "root:root 755" in before and "root:root 700" in before, f"antes={before} depois={after}")
        box.sh("runuser -u tarantula-web -- sh -c 'cd /var/lib/tarantula-web/storage; rm -f logs framework/views'; " f"dpkg -i {path} >/dev/null 2>&1")
        report.check(f"{tag} A1 (controle positivo): sem os symlinks o postinst recria os diretórios do estado com o dono e o modo certos",
                     all(stat(box, p) == "tarantula-web:tarantula-web 750" for p in ("/var/lib/tarantula-web/storage/logs", "/var/lib/tarantula-web/storage/framework/views")))
        tables = box.sh("php -r '$d=new PDO(\"sqlite:/var/lib/tarantula-web/database.sqlite\"); echo implode(\",\", $d->query(\"select name from sqlite_master where type=\\\"table\\\"\")->fetchAll(PDO::FETCH_COLUMN));'")[1]
        report.check(f"{tag} o postinst migrou o SQLite local da WEB (sessões/cache/jobs)", "sessions" in tables and "migrations" in tables, tables)
        conf = box.sh("dpkg-query -W -f='${Conffiles}\\n' tarantula-web")[1]
        report.check(f"{tag} web.env e o site nginx marcados como conffiles", "/etc/tarantula-web/web.env" in conf and "tarantula-web" in conf and "sites-available" in conf, conf)
        # Servidor real: nginx + o pool PHP-FPM PRÓPRIO do pacote (o ExecStart da unidade, à mão: sem systemd aqui; o systemd real é verify_systemd).
        box.sh("apt-get install -y --no-install-recommends curl >/dev/null 2>&1; ln -s /etc/nginx/sites-available/tarantula-web /etc/nginx/sites-enabled/tarantula-web; "
               "rm -f /etc/nginx/sites-enabled/default; mkdir -p /run/tarantula-web; (setsid /usr/lib/tarantula-web/php-fpm-run >/tmp/fpm.log 2>&1 &); sleep 3")
        code, out = box.sh("nginx -t 2>&1")
        sock = stat(box, "/run/tarantula-web/php-fpm.sock")
        report.check(f"{tag} `nginx -t` aceita o site do pacote e o pool próprio criou o soquete para o nginx (www-data:www-data 660)",
                     code == 0 and sock == "www-data:www-data 660", out + sock + box.sh("cat /tmp/fpm.log")[1][-300:])
        box.sh("nginx")
        time.sleep(2)
        status = box.sh("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8081/up")[1].strip()
        report.check(f"{tag} controle negativo: sem APP_KEY a aplicação NÃO serve (falha fechada, 500)", status == "500", status)
        box.sh("sed -i \"s|^APP_KEY=.*|APP_KEY=base64:$(head -c 32 /dev/urandom | base64)|\" /etc/tarantula-web/web.env")
        status = box.sh("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8081/up")[1].strip()
        report.check(f"{tag} com APP_KEY, /up responde 200 (PHP do Ubuntu {box.sh('php -r \"echo PHP_VERSION;\"')[1].strip()}, aplicação em /usr/share, estado em /var/lib)", status == "200", status)
        procs = box.sh("ps -eo user:32=,args= | grep 'php-fpm: ' | grep -v grep")[1]
        pools = [line.split(None, 1) for line in procs.splitlines() if "pool " in line]
        report.check(f"{tag} D3: o mestre usa a configuração do pacote e os workers do pool `tarantula-web` rodam como tarantula-web (nunca www-data)",
                     "master process (/etc/tarantula-web/php-fpm.conf)" in procs and bool(pools)
                     and all(user == "tarantula-web" and "pool tarantula-web" in rest for user, rest in pools), procs)
        headers = box.sh("curl -s -D - -o /dev/null http://127.0.0.1:8081/login")[1].lower()
        report.check(f"{tag} a aplicação envia CSP, X-Frame-Options e nosniff por trás do nginx do pacote",
                     "content-security-policy:" in headers and "x-frame-options: deny" in headers and "x-content-type-options: nosniff" in headers, headers[-500:])
        leaks = box.sh("for p in composer.json .env artisan; do curl -s -o /dev/null -w '%{http_code} ' http://127.0.0.1:8081/$p; done")[1]
        report.check(f"{tag} composer.json, .env e artisan não são servidos", "200" not in leaks, leaks)
        # Ciclo de vida: remove não apaga o estado; purge sem a variável também não.
        box.sh("echo DADO > /var/lib/tarantula-web/storage/marker; echo '# EDICAO-DO-ADMIN' >> /etc/tarantula-web/web.env")
        # Sem systemd aqui o prerm não para o pool: faz-se à mão (o `remove` parando a unidade é provado em verify_systemd). Com processo vivo o
        # `userdel` do purge recusa (cenário D8), e o resultado dependeria de os workers ociosos já terem saído.
        box.sh("pkill -f 'php-fpm: master'; nginx -s quit; sleep 2")
        box.sh("dpkg -r tarantula-web >/dev/null 2>&1")
        report.check(f"{tag} `remove` retira o app e mantém estado e web.env editado",
                     "DADO" in box.sh("cat /var/lib/tarantula-web/storage/marker")[1] and "EDICAO-DO-ADMIN" in box.sh("cat /etc/tarantula-web/web.env")[1]
                     and "No such file" in box.sh("ls /usr/share/tarantula-web 2>&1")[1])
        code, out = box.sh("dpkg -P tarantula-web 2>&1 | tail -3")
        report.check(f"{tag} `purge` sem TARANTULA_PURGE_DATA mantém o estado local; com ele apaga",
                     "DADO" in box.sh("cat /var/lib/tarantula-web/storage/marker")[1], out)
        box.sh(f"dpkg -i {path} >/dev/null 2>&1; TARANTULA_PURGE_DATA=yes dpkg -P tarantula-web >/dev/null 2>&1")
        report.check(f"{tag} `purge` com TARANTULA_PURGE_DATA=yes apaga o estado local e o usuário `tarantula-web`",
                     "No such file" in box.sh("ls /var/lib/tarantula-web 2>&1")[1] and box.sh("getent passwd tarantula-web; getent group tarantula-web")[1].strip() == "")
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
        # D7: o comando do README.Debian: a credencial do DONO num ARQUIVO 0600 root:root (o grupo do serviço não o lê), nunca a URL na linha de comando.
        sh("install -m 0600 -o root -g root /dev/null /etc/tarantula-server/secrets/migration_database_url; "
           "printf 'postgres://tarantula_owner:ownerpw@127.0.0.1:5432/tarantula' > /etc/tarantula-server/secrets/migration_database_url")
        # (A imagem do Ubuntu exclui /usr/share/doc na instalação: o README é lido do próprio .deb.)
        readme = sh(f"dpkg-deb --fsys-tarfile {deb(DEB_VERSION, 'tarantula-server')} | tar -xO ./usr/share/doc/tarantula-server/README.Debian")[1]
        code, out = sh("TARANTULA_SECRET_ENV=TARANTULA_MIGRATION_DATABASE_URL TARANTULA_MIGRATION_DATABASE_URL_FILE=/etc/tarantula-server/secrets/migration_database_url "
                       "/usr/lib/tarantula-server/entrypoint.sh /usr/bin/tarantula-server migrate 2>&1 | tail -2")
        report.check(f"{tag} D7: `migrate` pelo comando do README (credencial do dono em ARQUIVO 0600 root:root, sem URL com senha na linha de comando) aplica as migrações",
                     code == 0 and "up to date" in out and "TARANTULA_MIGRATION_DATABASE_URL_FILE=" in readme and "migrate" in readme
                     and not re.search(r"TARANTULA_MIGRATION_DATABASE_URL=postgres", readme)
                     and sh("runuser -u tarantula-server -- cat /etc/tarantula-server/secrets/migration_database_url 2>&1")[1].count("Permission denied") == 1, out)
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
        # --- D3: o pool PHP-FPM próprio da WEB sob systemd real; o php-fpm do Ubuntu não é tocado ---
        code, out = sh(f"apt-get install -y --no-install-recommends {deb(DEB_VERSION, 'tarantula-web', 'all')} 2>&1 | tail -3", timeout=1800)
        if "install ok installed" not in sh("dpkg-query -W -f='${Status}' tarantula-web")[1]:
            print(f"INFO  {tag} tarantula-web não é instalável neste release (PHP < 8.4): D3 não exercitado aqui", flush=True)
            return
        sh("sed -i \"s|^APP_KEY=.*|APP_KEY=base64:$(head -c 32 /dev/urandom | base64)|\" /etc/tarantula-web/web.env; "
           "ln -sf /etc/nginx/sites-available/tarantula-web /etc/nginx/sites-enabled/tarantula-web; rm -f /etc/nginx/sites-enabled/default; systemctl restart nginx")
        stock = sh("systemctl list-unit-files 'php*-fpm.service' --no-legend | awk '{print $1}' | head -1")[1].strip()  # o do Ubuntu (a imagem tem policy-rc.d: não sobe sozinho)
        pids = lambda unit: sh(f"systemctl show -p MainPID --value {unit}")[1].strip()  # noqa: E731
        report.check(f"{tag} D3: a instalação não sobe o pool próprio sozinha (e existe o {stock or '?'} do Ubuntu, que o teste inicia a seguir)",
                     sh("systemctl is-active tarantula-web")[1].strip() != "active" and bool(stock), stock)
        sh(f"systemctl start {stock}; systemctl start tarantula-web; sleep 2")
        ok = ""
        for _ in range(15):
            ok = sh("curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8081/up; echo -n ' '; curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8081/login")[1].strip()
            if ok == "200 200":
                break
            time.sleep(1)
        report.check(f"{tag} D3: `systemctl start tarantula-web` sobe o pool sandboxado; /up e /login respondem 200 (o /login grava a sessão no SQLite do estado)", ok == "200 200", ok)
        workers = sh("ps -eo user:32=,args= | grep 'pool tarantula-web' | grep -v grep")[1]
        props = dict(line.split("=", 1) for line in sh("systemctl show tarantula-web -p NoNewPrivileges -p ProtectSystem -p PrivateTmp")[1].split())
        report.check(f"{tag} D3: workers do pool como tarantula-web; unidade com NoNewPrivileges, ProtectSystem=strict e PrivateTmp carregados",
                     bool(workers.strip()) and all(line.split()[0] == "tarantula-web" for line in workers.splitlines())
                     and props == {"NoNewPrivileges": "yes", "ProtectSystem": "strict", "PrivateTmp": "yes"}, workers + str(props))
        own_before, stock_before = pids("tarantula-web"), pids(stock)
        sh(f"dpkg -i --force-confold {deb(DEB_VERSION_NEXT, 'tarantula-web', 'all')} 2>&1 | tail -3")
        time.sleep(3)
        own_after, stock_after = pids("tarantula-web"), pids(stock)
        report.check(f"{tag} D3: o upgrade da WEB reinicia SÓ o pool próprio (MainPID {own_before} -> {own_after}); o {stock} do Ubuntu continua o mesmo ({stock_before})",
                     own_before not in ("", "0") and own_after not in ("", "0", own_before) and stock_before not in ("", "0") and stock_after == stock_before
                     and sh("systemctl is-active tarantula-web")[1].strip() == "active", f"{own_before}->{own_after} {stock}:{stock_before}->{stock_after}")
        sh("dpkg -r tarantula-web >/dev/null 2>&1")
        report.check(f"{tag} D3: `remove` da WEB para o pool próprio e o {stock} do Ubuntu segue ativo",
                     sh("systemctl is-active tarantula-web")[1].strip() != "active" and sh(f"systemctl is-active {stock}")[1].strip() == "active")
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
    parser.add_argument("--only", default="all", choices=["all", "server", "systemd", "web", "static"])
    args = parser.parse_args()
    if args.command == "verify" and args.only == "static":  # sem Podman nem .deb construído: só o texto do site nginx (07-T17)
        from package_oci import static_proxy  # noqa: E402
        report = Report()
        static_proxy(report, ("deb",))
        report.summary()
        return report.exit_code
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
