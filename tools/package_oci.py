"""Imagens OCI do SERVER e da WEB (07-T4): construção e verificação. Só biblioteca padrão + Podman.

    python -X utf8 tools/package_oci.py build  [server|web|all]
    python -X utf8 tools/package_oci.py verify [server|web|all]
    python -X utf8 tools/package_oci.py verify static    # só texto, sem Podman: compose e proxy do WebSocket do terminal nos dois nginx
    python -X utf8 tools/package_oci.py clean           # remove imagens, volumes e contêineres desta trilha

Contrato e limites: docs/arquitetura/ond07/07-T4-oci.md. A verificação nunca usa banco ou segredo reais: tudo é
descartável, gerado na hora, no loopback de um pod do Podman; nada é publicado.
"""
from __future__ import annotations

import argparse
import base64
import io
import re
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import package_common as C  # noqa: E402
from package_common import CANARY, ROOT, VERSION, WORK, Report, podman, text  # noqa: E402

SERVER_IMAGE = f"localhost/tarantula-server:{VERSION}"
WEB_IMAGE = f"localhost/tarantula-web:{VERSION}"
WEB_APP_IMAGE = f"localhost/tarantula-web-app:{VERSION}"  # etapa `app` da WEB (o .deb da WEB reutiliza)
BUILDER_IMAGE = f"localhost/tarantula-build:{VERSION}"  # etapa `builder` do SERVER (binários; o .deb reutiliza)
PG_IMAGE = "docker.io/library/postgres:18.6"
NATS_IMAGE = "docker.io/library/nats:2.15.1"
BASE_IMAGE = "docker.io/library/debian:bookworm-slim"
PREFIX = "tarantula-pkg-"  # tudo que esta trilha cria no Podman começa por isto (clean remove só isto)
HARDENING = ["--read-only", "--tmpfs", "/tmp:rw,noexec,nosuid,size=64m", "--cap-drop", "ALL", "--security-opt", "no-new-privileges"]


def run_logged(command: list[str], log: Path) -> int:
    log.parent.mkdir(parents=True, exist_ok=True)
    with log.open("wb") as handle:
        return subprocess.run(command, stdout=handle, stderr=subprocess.STDOUT).returncode


def build_server() -> None:
    ctx = C.rust_context(WORK / "ctx-rust")
    containerfile = ctx / "packaging/oci/server/Containerfile"
    registry = C.podman_rust.cargo_registry()
    common = ["podman", "build", "--pull=never", "-f", str(containerfile), "-v", f"{registry}:/host-registry:ro"]
    log = WORK / "build-server.log"
    print("SERVER: compilando (release, offline) ...", flush=True)
    started = time.time()
    if run_logged(common + ["--target", "builder", "-t", BUILDER_IMAGE, str(ctx)], log) != 0:
        sys.exit(f"falha na etapa builder; veja {log}\n{log.read_text(errors='replace')[-3000:]}")
    print(f"SERVER: builder pronto em {int(time.time() - started)} s; montando a imagem final ...", flush=True)
    if run_logged(common + ["--format", "docker", "-t", SERVER_IMAGE, str(ctx)], log) != 0:
        sys.exit(f"falha na imagem final; veja {log}\n{log.read_text(errors='replace')[-3000:]}")
    print(f"SERVER: {SERVER_IMAGE} pronta", flush=True)


def build_web() -> None:
    ctx = C.web_context(WORK / "ctx-web")
    log = WORK / "build-web.log"
    print("WEB: compilando (composer + npm, com rede) ...", flush=True)
    started = time.time()
    base = ["podman", "build", "--format", "docker", "-f", str(ctx / "packaging/oci/web/Containerfile")]
    if run_logged(base + ["--target", "app", "-t", WEB_APP_IMAGE, str(ctx)], log) != 0:
        sys.exit(f"falha na etapa app da WEB; veja {log}\n{log.read_text(errors='replace')[-3000:]}")
    if run_logged(base + ["-t", WEB_IMAGE, str(ctx)], log) != 0:
        sys.exit(f"falha no build da WEB; veja {log}\n{log.read_text(errors='replace')[-3000:]}")
    print(f"WEB: {WEB_IMAGE} pronta em {int(time.time() - started)} s", flush=True)


# --------------------------------------------------------------------------------------------------------
# Verificação
# --------------------------------------------------------------------------------------------------------

def inspect(image: str) -> dict:
    import json
    return json.loads(podman("image", "inspect", image).stdout)[0]  # `Healthcheck` fica no topo (não em Config)


def export_fs(image: str, name: str) -> bytes:
    podman("rm", "-f", "-v", name, check=False)
    podman("create", "--name", name, image, "true")
    try:
        return podman("export", name, timeout=900).stdout
    finally:
        podman("rm", "-f", "-v", name, check=False)


def static_checks(report: Report, image: str, label: str, volumes: set[str]) -> None:
    data = inspect(image)
    config = data["Config"]
    user = config.get("User", "")
    report.check(f"{label}: usuário padrão não é root ({user!r})", user.split(":")[0] not in ("", "0", "root"))
    report.check(f"{label}: HEALTHCHECK declarado", bool((data.get("Healthcheck") or {}).get("Test")))
    report.check(f"{label}: volumes explícitos {sorted(volumes)}", set((config.get("Volumes") or {}).keys()) == volumes, str(config.get("Volumes")))
    leaked = [line.split("=")[0] for line in (config.get("Env") or [])
              # GPG_KEYS: impressões digitais PÚBLICAS de quem assina o PHP, vindas da imagem base oficial.
              if re.search(r"(KEY|PASSWORD|SECRET|TOKEN)[A-Z_]*=.+", line) and not line.startswith(("TARANTULA_SECRET_ENV=", "GPG_KEYS="))]
    report.check(f"{label}: nenhuma variável de segredo com valor na imagem", not leaked, "; ".join(leaked))
    report.check(f"{label}: rótulo de não distribuição (sem assinatura)",
                 config.get("Labels", {}).get("org.tarantula.distribution") == "unsigned-not-for-distribution")
    # Varredura do conteúdo: limpo, e o controle positivo (a MESMA varredura acha o segredo e o .env plantados).
    found = C.scan_tar(export_fs(image, PREFIX + "scan"), [CANARY])
    report.check(f"{label}: varredura de segredos no sistema de arquivos da imagem está limpa", not found, "; ".join(found[:5]))
    planted = Path(tempfile.mkdtemp(prefix="pkg-canary-"))
    canary_image = f"localhost/{PREFIX}canary:1"
    try:
        (planted / "Containerfile").write_text(
            f"FROM {image}\nUSER 0\nRUN echo '{CANARY}' > /srv-canary.txt && printf 'APP_KEY=x\\n' > /.env && "
            "printf -- '-----BEGIN PRIVATE KEY-----\\nQUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5\\n-----END PRIVATE KEY-----\\n' > /srv-key.txt && "
            "printf 'APP_KEY=base64:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5\\n' > /srv-appkey.txt\n",
            encoding="utf-8")
        podman("build", "--pull=never", "-t", canary_image, str(planted))
        hits = C.scan_tar(export_fs(canary_image, PREFIX + "scan2"), [CANARY])
        report.check(f"{label}: controle positivo (a varredura acha o segredo, o .env, a chave PEM e a APP_KEY base64: plantados)",
                     any("srv-canary" in x for x in hits) and any(x.endswith(":.env") for x in hits)
                     and any("srv-key" in x for x in hits) and any("srv-appkey" in x for x in hits), "; ".join(hits))
    finally:
        podman("rmi", "-f", canary_image, check=False)
        shutil.rmtree(planted, ignore_errors=True)
    print(f"INFO  {label}: tamanho da imagem {inspect(image)['Size'] / 1e6:.0f} MB", flush=True)


def gen_blocklist(directory: Path) -> str:
    """Lista de senhas bloqueadas ASSINADA e descartável (só para o teste): Ed25519 bruto via openssl, num contêiner."""
    script = (
        "command -v openssl >/dev/null || { apt-get update -qq && apt-get install -y -qq openssl >/dev/null; }; "
        "cd /w; printf '%s\\n' \"$(printf 'senha-so-de-teste' | sha256sum | cut -d' ' -f1)\" > passwords.txt; "
        "openssl genpkey -algorithm ed25519 -out /tmp/k.pem 2>/dev/null; "
        "openssl pkeyutl -sign -inkey /tmp/k.pem -rawin -in passwords.txt -out passwords.txt.sig; "
        "printf 'PUBKEY=%s\\n' \"$(openssl pkey -in /tmp/k.pem -pubout -outform DER | tail -c 32 | od -An -tx1 | tr -d ' \\n')\""
    )
    out = podman("run", "--rm", "--pull=never", "-v", f"{directory}:/w", BASE_IMAGE, "sh", "-c", script, timeout=300)
    match = re.search(r"PUBKEY=([0-9a-f]{64})", text(out))
    if not match:
        sys.exit(f"não consegui gerar a lista assinada de teste: {text(out)[-500:]}")
    return match.group(1)


def verify_server(report: Report) -> None:
    static_checks(report, SERVER_IMAGE, "SERVER", {"/var/lib/tarantula/artifacts", "/var/lib/tarantula/data"})
    work = WORK / "run"
    shutil.rmtree(work, ignore_errors=True)
    sd = work / "secrets"
    sd.mkdir(parents=True)
    (work / "bl").mkdir()
    pod, pg, nats, srv = PREFIX + "pod", PREFIX + "pg", PREFIX + "nats", PREFIX + "srv"
    volumes = {k: PREFIX + k for k in ("pgdata", "art", "data", "nats")}
    podman("pod", "rm", "-f", pod, check=False)
    for volume in volumes.values():
        podman("volume", "rm", "-f", volume, check=False)

    def secret(name: str, value: str) -> None:
        (sd / name).write_text(value, encoding="ascii")
        (sd / name).chmod(0o644)  # lido pelo uid do contêiner; o diretório é descartável e fica fora do Git

    pw = {k: secrets.token_hex(16) for k in ("pg_admin", "owner", "app", "recovery")}
    secret("pg_admin_password", pw["pg_admin"])
    secret("db_owner_password", pw["owner"])
    secret("db_app_password", pw["app"])
    secret("db_recovery_password", pw["recovery"])
    # No pod o PostgreSQL, o NATS e o SERVER dividem o loopback (o desenho da composição, sem rede de pontes).
    secret("database_url", f"postgres://tarantula_app:{pw['app']}@127.0.0.1:5432/tarantula")
    secret("migration_database_url", f"postgres://tarantula_owner:{pw['owner']}@127.0.0.1:5432/tarantula")
    secret("totp_key", secrets.token_hex(32))
    token = secrets.token_hex(16)
    secret("nats_token", token)
    secret("nats_auth.conf", f'authorization {{\n  token: "{token}"\n}}\n')
    public_key = gen_blocklist(work / "bl")
    sd_mount = ["-v", f"{sd}:/run/secrets:ro"]
    blocklist = ["-v", f"{work / 'bl'}:/etc/tarantula/blocklist:ro"]
    server_env = [
        "-e", "TARANTULA_DATABASE_URL_FILE=/run/secrets/database_url",
        "-e", "TARANTULA_TOTP_KEY_FILE=/run/secrets/totp_key",
        "-e", "TARANTULA_PASSWORD_BLOCKLIST_PATH=/etc/tarantula/blocklist/passwords.txt",
        "-e", f"TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY={public_key}",
        "-e", "TARANTULA_NATS_URL=nats://127.0.0.1:4222",
        "-e", "TARANTULA_NATS_TOKEN_FILE=/run/secrets/nats_token",
    ]
    compose_dir = ROOT / "packaging/oci/compose"
    try:
        podman("pod", "create", "--name", pod)
        # PostgreSQL com o script de provisionamento e o endurecimento do exemplo de composição.
        podman("run", "-d", "--pod", pod, "--name", pg, "--pull=never", "--read-only", "--tmpfs", "/tmp", "--tmpfs", "/var/run/postgresql",
               "--cap-drop", "ALL", "--cap-add", "CHOWN", "--cap-add", "DAC_OVERRIDE", "--cap-add", "FOWNER", "--cap-add", "SETGID",
               "--cap-add", "SETUID", "--security-opt", "no-new-privileges", "-v", f"{volumes['pgdata']}:/var/lib/postgresql",
               "-v", f"{compose_dir / 'postgres-init.sh'}:/docker-entrypoint-initdb.d/10-tarantula.sh:ro", *sd_mount,
               "-e", "POSTGRES_DB=tarantula", "-e", "POSTGRES_PASSWORD_FILE=/run/secrets/pg_admin_password",
               "-e", "TARANTULA_DB_OWNER_PASSWORD_FILE=/run/secrets/db_owner_password",
               "-e", "TARANTULA_DB_APP_PASSWORD_FILE=/run/secrets/db_app_password",
               "-e", "TARANTULA_DB_RECOVERY_PASSWORD_FILE=/run/secrets/db_recovery_password", PG_IMAGE)
        ready = False
        query = "select count(*) from pg_roles where rolname in ('tarantula_owner','tarantula_app','tarantula_console')"
        for _ in range(60):
            probe = podman("exec", pg, "psql", "-U", "postgres", "-d", "tarantula", "-h", "127.0.0.1", "-Atc", query, check=False)
            if probe.returncode == 0 and text(probe).strip() == "3":
                ready = True
                break
            time.sleep(2)
        report.check("PostgreSQL (somente leitura, capacidades mínimas) subiu e o postgres-init.sh criou os 3 logins", ready,
                     text(podman("logs", pg, check=False))[-800:])
        if not ready:
            return
        privileged = text(podman("exec", pg, "psql", "-U", "postgres", "-d", "tarantula", "-h", "127.0.0.1", "-Atc",
                                 "select count(*) from pg_roles where rolname like 'tarantula%' and (rolsuper or rolbypassrls or rolcreaterole)",
                                 check=False)).strip()
        report.check("nenhum papel do Tarântula é SUPERUSER, BYPASSRLS ou CREATEROLE", privileged == "0", privileged)
        podman("run", "-d", "--pod", pod, "--name", nats, "--pull=never", "--read-only", "--cap-drop", "ALL", "--security-opt",
               "no-new-privileges", "-v", f"{volumes['nats']}:/data", "-v", f"{compose_dir / 'nats.conf'}:/etc/nats/nats.conf:ro",
               "-v", f"{sd / 'nats_auth.conf'}:/etc/nats/auth.conf:ro", NATS_IMAGE, "-c", "/etc/nats/nats.conf")
        # Migração pelo caminho existente (`tarantula-server migrate`, credencial do DONO, contêiner de uso único).
        mig = podman("run", "--rm", "--pod", pod, "--pull=never", *HARDENING, *sd_mount,
                     "-e", "TARANTULA_MIGRATION_DATABASE_URL_FILE=/run/secrets/migration_database_url",
                     SERVER_IMAGE, "tarantula-server", "migrate", check=False, timeout=300)
        report.check("migrate (uso único, FS somente leitura, não-root) aplica as migrações", mig.returncode == 0 and "up to date" in text(mig),
                     text(mig)[-500:])
        cfg = podman("run", "--rm", "--pod", pod, "--pull=never", *HARDENING, *sd_mount, *blocklist, *server_env, SERVER_IMAGE,
                     "tarantula-server", "config", "check", check=False)
        report.check("config check aceita a configuração do exemplo (saída 0)", cfg.returncode == 0, text(cfg)[-800:])
        # Entrypoint falha fechado: NOME e NOME_FILE juntos, e arquivo ausente, recusam a subida (controle negativo).
        both = podman("run", "--rm", "--pod", pod, "--pull=never", *sd_mount, "-e", "TARANTULA_TOTP_KEY=x", "-e",
                      "TARANTULA_TOTP_KEY_FILE=/run/secrets/totp_key", SERVER_IMAGE, "true", check=False)
        gone = podman("run", "--rm", "--pod", pod, "--pull=never", "-e", "TARANTULA_TOTP_KEY_FILE=/run/secrets/nao-existe",
                      SERVER_IMAGE, "true", check=False)
        report.check("entrypoint falha fechado (NOME e NOME_FILE juntos = 64; arquivo ausente = 64)",
                     both.returncode == 64 and gone.returncode == 64, f"{both.returncode}/{gone.returncode}")
        # D2: o nome de TARANTULA_SECRET_ENV entra num `eval`. Sem validação, este nome faria o entrypoint sair com 7 (injeção); com ela, 64.
        def entry(*envs: str, mounts: tuple = (), command: tuple = ("true",)) -> int:
            args = [x for e in envs for x in ("-e", e)]
            return podman("run", "--rm", "--pod", pod, "--pull=never", *mounts, *args, SERVER_IMAGE, *command, check=False).returncode
        injected = entry("TARANTULA_SECRET_ENV=X};exit${IFS}7;:${Y")
        globbed = entry("TARANTULA_SECRET_ENV=*")
        empty = entry("TARANTULA_SECRET_ENV=TARANTULA_TOTP_KEY", "TARANTULA_TOTP_KEY_FILE=")
        good = entry("TARANTULA_SECRET_ENV=TARANTULA_TOTP_KEY", "TARANTULA_TOTP_KEY_FILE=/run/secrets/totp_key", mounts=tuple(sd_mount),
                     command=("sh", "-c", 'test -n "$TARANTULA_TOTP_KEY" && test -z "${TARANTULA_TOTP_KEY_FILE:-}"'))
        report.check("entrypoint: nome inválido em TARANTULA_SECRET_ENV (injeção por eval, curinga) e NOME_FILE definido mas vazio saem 64; "
                     "controle positivo: NOME_FILE válido entrega o valor", (injected, globbed, empty, good) == (64, 64, 64, 0),
                     f"injeção={injected} curinga={globbed} vazio={empty} válido={good}")
        podman("run", "-d", "--pod", pod, "--name", srv, "--pull=never", *HARDENING, *sd_mount, *blocklist, *server_env,
               "-v", f"{volumes['art']}:/var/lib/tarantula/artifacts", "-v", f"{volumes['data']}:/var/lib/tarantula/data", SERVER_IMAGE)
        healthy = False
        for _ in range(45):
            if podman("healthcheck", "run", srv, check=False).returncode == 0:
                healthy = True
                break
            if podman("inspect", "-f", "{{.State.Status}}", srv, check=False).stdout.decode().strip() != "running":
                break
            time.sleep(2)
        report.check("healthcheck da imagem passa (GET /healthz/ready = 200, com PostgreSQL)", healthy, text(podman("logs", srv, check=False))[-1000:])
        body = text(podman("exec", srv, "bash", "-c",
                           "exec 3<>/dev/tcp/127.0.0.1/8080; printf 'GET /healthz/ready HTTP/1.0\\r\\n\\r\\n' >&3; cat <&3", check=False))
        print("INFO  /healthz/ready:", body.replace("\n", " ")[-200:], flush=True)
        report.check("o SERVER fala com o NATS do exemplo (messaging = ok no /healthz/ready)", '"messaging":"ok"' in body, body[-300:])
        uid = text(podman("exec", srv, "id", "-u", check=False)).strip()
        report.check(f"processo do serviço roda como uid 10001, não root (uid={uid})", uid == "10001")
        w = podman("exec", srv, "sh", "-c", "touch /usr/local/bin/x 2>&1; touch /etc/x 2>&1; touch /var/lib/tarantula/x 2>&1", check=False)
        report.check("FS raiz somente leitura (escrita em /usr/local/bin, /etc e na raiz do estado é negada)",
                     text(w).count("Read-only file system") + text(w).count("Permission denied") >= 3, text(w))
        ok_w = podman("exec", srv, "sh", "-c", "touch /var/lib/tarantula/artifacts/persist.marker && touch /tmp/ok", check=False)
        report.check("volume de artefatos e /tmp (tmpfs) gravam como não-root (controle positivo)", ok_w.returncode == 0, text(ok_w))
        # Volume persistente sobrevive: recria o contêiner do SERVER e reinicia o PostgreSQL.
        podman("rm", "-f", "-v", srv)
        again = podman("run", "--rm", "--pod", pod, "--pull=never", *HARDENING, "-v", f"{volumes['art']}:/var/lib/tarantula/artifacts",
                       SERVER_IMAGE, "ls", "/var/lib/tarantula/artifacts", check=False)
        report.check("o volume de artefatos sobrevive à recriação do contêiner (marcador presente)", "persist.marker" in text(again), text(again))
        podman("restart", pg, check=False)
        applied = ""
        for _ in range(30):
            applied = text(podman("exec", pg, "psql", "-U", "postgres", "-d", "tarantula", "-h", "127.0.0.1", "-Atc",
                                  "select count(*) from _sqlx_migrations", check=False)).strip()
            if applied.isdigit():
                break
            time.sleep(2)
        report.check(f"o volume do PostgreSQL sobrevive ao reinício ({applied} migrações aplicadas)", applied.isdigit() and int(applied) > 100, applied)
    finally:
        podman("pod", "rm", "-f", pod, check=False)
        for volume in volumes.values():
            podman("volume", "rm", "-f", volume, check=False)
        shutil.rmtree(work, ignore_errors=True)


def verify_web_context(report: Report) -> None:
    """D1: o contexto de build da WEB parte do que o Git rastreia (allowlist), e a varredura de APP_KEY (`base64:`) e de URL com senha
    tem controle positivo. Hermético: um repositório Git temporário, nada do repositório real é alterado."""
    import subprocess
    real = C.web_context(WORK / "ctx-web-verify")  # sai com erro se a varredura achar segredo
    tracked = {p.relative_to(ROOT / "Tarantula-WEB").as_posix() for p in C.tracked_files(ROOT, "Tarantula-WEB")}
    built = {p.relative_to(real / "web").as_posix() for p in (real / "web").rglob("*") if p.is_file()}
    report.check(f"WEB: o contexto real ({len(built)} arquivos) só tem arquivos rastreados pelo Git, sem .env nem testes, e a varredura está limpa",
                 bool(built) and built <= tracked and not any(n.startswith(".env") or n.startswith("tests/") for n in built), str(sorted(built - tracked)[:5]))
    tmp = Path(tempfile.mkdtemp(prefix="pkg-ctx-"))
    try:
        web = tmp / "Tarantula-WEB"
        web.mkdir()
        subprocess.run(["git", "-C", str(tmp), "init", "-q"], check=True)
        (web / "app.php").write_text("<?php // rastreado, limpo\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(tmp), "add", "Tarantula-WEB/app.php"], check=True)
        # Soltos (não rastreados): não podem entrar. O primeiro é inocente para a varredura (só a lista do Git o barra); os outros dois ela
        # acharia (nota com senha, banco local), então se a lista falhar a varredura ainda os pega: camadas separadas.
        (web / "rascunho.txt").write_text("nota solta, sem segredo\n", encoding="utf-8")
        loose = ("rascunho.txt", "notas-soltas.txt", "local.sqlite")

        def built() -> set[str] | str:
            try:
                return {p.name for p in (C.web_context(tmp / "ctx", repo=tmp) / "web").rglob("*") if p.is_file()}
            except SystemExit as stop:  # o solto entrou no contexto e a varredura o achou: falha da verificação, não queda do script
                return str(stop)[:300]
        first = built()
        (web / "notas-soltas.txt").write_text("DB_URL=postgres://admin:hunter2@db.example.test/app\n", encoding="utf-8")
        (web / "local.sqlite").write_bytes(b"SQLite format 3\0")
        second = built()
        report.check("WEB: arquivo solto que o Git não rastreia (rascunho; depois nota com senha e banco local) NÃO entra no contexto; o rastreado entra (controle positivo)",
                     isinstance(first, set) and isinstance(second, set) and "app.php" in first and "app.php" in second
                     and not (set(loose) & first) and not (set(loose) & second), f"{first} | {second}")

        def leaks(name: str, content: str) -> bool:
            (web / name).write_text(content, encoding="utf-8")
            subprocess.run(["git", "-C", str(tmp), "add", f"Tarantula-WEB/{name}"], check=True)
            try:
                C.web_context(tmp / "ctx2", repo=tmp)
                return False
            except SystemExit as stop:
                return name in str(stop)
            finally:  # um arquivo por vez: o seguinte não pode ser acusado por causa do anterior
                subprocess.run(["git", "-C", str(tmp), "rm", "-q", "--cached", f"Tarantula-WEB/{name}"], check=True)
                (web / name).unlink()
        report.check("WEB: a varredura do contexto acha APP_KEY base64: e URL com senha em arquivo rastreado (controle positivo), e não acusa o que é só nome",
                     leaks("a.txt", "APP_KEY=base64:QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVowMTIzNDU2Nzg5\n")
                     and leaks("b.txt", "BANCO=postgres://tarantula_app:s3nha-forte@127.0.0.1:5432/t\n")
                     and not leaks("c.txt", "APP_KEY=\nBANCO=postgres://usuario:${SENHA}@host/db\nSERVER=http://127.0.0.1:8080\n"))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def verify_web(report: Report) -> None:
    static_checks(report, WEB_IMAGE, "WEB", {"/var/lib/tarantula-web"})
    verify_web_context(report)
    with tarfile.open(fileobj=io.BytesIO(export_fs(WEB_IMAGE, PREFIX + "webfs"))) as archive:
        names = [m.name for m in archive if m.isfile() or m.isdir()]
    report.check("WEB: sem pacotes de desenvolvimento nem testes na imagem (phpunit, pint, tests/)",
                 not any(n.startswith(("srv/app/vendor/phpunit", "srv/app/vendor/laravel/pint", "srv/app/tests")) for n in names))
    report.check("WEB: public/build presente e sem node_modules na imagem",
                 any(n.startswith("srv/app/public/build/") for n in names) and not any("node_modules" in n for n in names))
    volume, name = PREFIX + "webdata", PREFIX + "web"
    podman("volume", "rm", "-f", volume, check=False)
    key_dir = WORK / "run-web"
    shutil.rmtree(key_dir, ignore_errors=True)
    key_dir.mkdir(parents=True)
    (key_dir / "app_key").write_text("base64:" + base64.b64encode(secrets.token_bytes(32)).decode(), encoding="ascii")
    (key_dir / "app_key").chmod(0o644)
    common = [*HARDENING, "-v", f"{key_dir}:/run/secrets:ro", "-v", f"{volume}:/var/lib/tarantula-web", "-e", "APP_KEY_FILE=/run/secrets/app_key",
              "-e", "APP_URL=https://tarantula.example.test", "-e", "TARANTULA_SERVER_URL=http://127.0.0.1:8080"]
    try:
        bad = podman("run", "--rm", "--pull=never", WEB_IMAGE, check=False, timeout=60)
        report.check("WEB: sem APP_KEY a imagem recusa subir (saída 64)", bad.returncode == 64, text(bad)[-300:])
        podman("run", "-d", "--name", name, "--pull=never", *common, WEB_IMAGE)
        up = False
        for _ in range(40):
            if podman("healthcheck", "run", name, check=False).returncode == 0:
                up = True
                break
            time.sleep(2)
        report.check("WEB: healthcheck passa (GET /up = 200 com FS somente leitura)", up, text(podman("logs", name, check=False))[-1500:])
        ps = text(podman("exec", name, "sh", "-c", "ps -o user=,args= | grep -E 'nginx|php-fpm' | grep -v grep", check=False))
        report.check("WEB: php-fpm e nginx rodam, e nenhum como root", "php-fpm" in ps and "nginx" in ps and "root" not in ps.split(), ps.strip())
        w = podman("exec", name, "sh", "-c", "touch /srv/app/x 2>&1; touch /etc/x 2>&1", check=False)
        report.check("WEB: FS raiz e código somente leitura", text(w).count("Read-only file system") + text(w).count("Permission denied") >= 2, text(w))
        login = text(podman("exec", name, "sh", "-c", "wget -q -S -O /dev/null http://127.0.0.1:8081/login 2>&1", check=False)).lower()
        report.check("WEB: a aplicação envia CSP, X-Frame-Options e nosniff",
                     "content-security-policy:" in login and "x-frame-options: deny" in login and "x-content-type-options: nosniff" in login, login[-600:])
        leaks = text(podman("exec", name, "sh", "-c", "for p in composer.json .env artisan app/Http/Kernel.php; do "
                            "wget -q -S -O /dev/null http://127.0.0.1:8081/$p 2>&1 | head -1; done", check=False))
        report.check("WEB: composer.json, .env e fontes fora de public/ não são servidos", "200 OK" not in leaks, leaks)
        podman("exec", name, "sh", "-c", "touch /var/lib/tarantula-web/storage/persist.marker")
        podman("rm", "-f", "-v", name)
        podman("run", "-d", "--name", name, "--pull=never", *common, WEB_IMAGE)
        marker = ""
        for _ in range(20):
            marker = text(podman("exec", name, "ls", "/var/lib/tarantula-web/storage", check=False))
            if "persist.marker" in marker:
                break
            time.sleep(1)
        report.check("WEB: o volume de estado sobrevive à recriação do contêiner", "persist.marker" in marker, marker)
        # Supervisão: se o php-fpm morrer, o contêiner sai (não fica de pé só com o nginx).
        podman("exec", name, "sh", "-c", "kill $(cat /tmp/php-fpm.pid)", check=False)
        state = ""
        for _ in range(10):
            time.sleep(1)
            state = podman("inspect", "-f", "{{.State.Status}}", name, check=False).stdout.decode().strip()
            if state == "exited":
                break
        report.check(f"WEB: a morte do php-fpm derruba o contêiner ({state})", state == "exited", state)
    finally:
        podman("rm", "-f", "-v", name, check=False)
        podman("volume", "rm", "-f", volume, check=False)
        shutil.rmtree(key_dir, ignore_errors=True)


def static_compose(report: Report) -> None:
    """Conferência ESTÁTICA do exemplo de composição. Não há provedor compose nesta máquina: o arquivo NÃO é executado
    (a mesma topologia roda como pod em verify_server)."""
    compose = (ROOT / "packaging/oci/compose/compose.yaml").read_text(encoding="utf-8")
    for service in ("postgres", "nats", "server", "web"):
        report.check(f"compose: serviço {service} declarado", re.search(rf"^  {service}:", compose, re.M) is not None)
    anchor = compose.split("x-hardening: &hardening", 1)[1].split("\nservices:", 1)[0]
    report.check("compose: o bloco de endurecimento tem read_only, cap_drop ALL e no-new-privileges",
                 "read_only: true" in anchor and "cap_drop: [ALL]" in anchor and "no-new-privileges" in anchor)
    report.check("compose: postgres, server, migrate, nats e web usam o bloco de endurecimento", compose.count("<<: *hardening") >= 5)
    report.check("compose: SERVER e WEB com usuário não-root explícito", len(re.findall(r'user: "1000\d:1000\d"', compose)) >= 3)
    report.check("compose: nenhuma porta publicada fora do loopback (as do canal de AGENT estão comentadas)",
                 not re.findall(r'^\s+- "(?!127\.0\.0\.1:)[0-9]', compose, re.M))
    inline = [line.strip() for line in compose.splitlines()
              if re.match(r"\s+[A-Z_]*(KEY|PASSWORD|TOKEN|SECRET)[A-Z_]*:\s*\S", line)
              and not re.match(r"\s+[A-Z_]+_(FILE|PATH):", line) and "${" not in line and "/run/secrets/" not in line]
    report.check("compose: nenhum segredo embutido (só NOME_FILE, secrets por arquivo e ${VAR})", not inline, "; ".join(inline))
    report.check("compose: WEB e NATS dividem o espaço de rede do SERVER (loopback)", compose.count('network_mode: "service:server"') >= 2)
    # O que de fato alcança o PostgreSQL: quem está na rede dele, e quem usa o espaço de rede de um serviço que está (WEB e NATS herdam as
    # redes do SERVER). Não é "só do SERVER": é dívida de desenho documentada; o conjunto esperado muda se alguém mexer na topologia.
    reach = compose_reach(compose)
    can_reach_pg = sorted(name for name, nets in reach.items() if nets & reach.get("postgres", set()))
    report.check("compose: o PostgreSQL só está na rede interna `backend` (internal: true), sem `edge`",
                 reach.get("postgres") == {"backend"} and "internal: true" in compose, str(reach.get("postgres")))
    report.check("compose: alcançam o PostgreSQL migrate, nats, postgres, server e web (WEB e NATS herdam as redes do SERVER: dívida de desenho)",
                 can_reach_pg == ["migrate", "nats", "postgres", "server", "web"], str(can_reach_pg))
    secrets_of = compose_secrets(compose)
    db_secret = re.compile(r"database_url|migration_database_url|db_|pg_admin")
    report.check("compose: o que protege o banco é a credencial: WEB e NATS não montam nenhum segredo do banco (e o SERVER monta database_url: controle positivo)",
                 not any(db_secret.search(x) for svc in ("web", "nats") for x in secrets_of.get(svc, [])) and "database_url" in secrets_of.get("server", []),
                 str({k: v for k, v in secrets_of.items() if k in ("web", "nats", "server")}))


def compose_services(compose: str) -> dict[str, str]:
    """Texto de cada serviço do compose.yaml (bloco entre `services:` e o `networks:` de topo)."""
    body = compose.split("\nservices:\n", 1)[1].split("\nnetworks:\n", 1)[0]
    return {m.group(1): m.group(2) for m in re.finditer(r"^  ([a-z]+):\n((?:(?:    .*)?\n)*)", body, re.M)}


def compose_reach(compose: str) -> dict[str, set[str]]:
    """Serviço -> redes a que ele de fato pertence: as próprias, ou as do serviço cujo espaço de rede usa (`network_mode: service:X`)."""
    services = compose_services(compose)

    def own(block: str) -> set[str]:
        found = re.search(r"^    networks: \[([^\]]*)\]", block, re.M)
        return set(re.findall(r"\w+", found.group(1))) if found else set()

    reach = {}
    for name, block in services.items():
        shared = re.search(r'^    network_mode: "service:(\w+)"', block, re.M)
        reach[name] = own(services[shared.group(1)]) if shared else own(block)
    return reach


def compose_secrets(compose: str) -> dict[str, list[str]]:
    """Serviço -> nomes dos segredos que ele monta (`secrets: [a, b]` ou lista com `- a` / `- source: a`)."""
    result = {}
    for name, block in compose_services(compose).items():
        inline = re.search(r"^    secrets: \[([^\]]*)\]", block, re.M)
        listed = re.search(r"^    secrets:\n((?:      .*\n)+)", block, re.M)
        text_ = inline.group(1) if inline else (listed.group(1) if listed else "")
        result[name] = [x for x in re.findall(r"[a-z_]+", re.sub(r"source:|target:\s*\S+", " ", text_)) if x not in ("source", "target")]
    return result


WS_LOCATION = re.compile(r"location\s*=\s*/api/v1/terminal/ws\s*\{")
NGINX_CONFS = {"oci": ("OCI nginx.conf", "packaging/oci/web/nginx.conf"),
               "deb": ("DEB tarantula-web.nginx", "packaging/deb/web/tarantula-web.nginx")}


def ws_proxy_findings(conf: str) -> list[str]:
    """07-T17: defeitos do proxy do WebSocket do terminal num arquivo nginx (lista vazia = conforme). Só texto: não executa o nginx
    (`nginx -t` é à parte). Comentários são ignorados, para o texto explicativo não valer como diretiva nem como defeito."""
    conf = re.sub(r"(?m)#.*$", "", conf)
    starts = WS_LOCATION.findall(conf)
    if len(starts) != 1:
        return [f"precisa de exatamente um `location = /api/v1/terminal/ws` (achou {len(starts)})"]
    opening = WS_LOCATION.search(conf)
    depth, end = 0, None
    for index in range(opening.end() - 1, len(conf)):
        depth += {"{": 1, "}": -1}.get(conf[index], 0)
        if depth == 0:
            end = index
            break
    block = conf[opening.end():end] if end is not None else ""
    found = []
    # Só esse caminho vai ao SERVER, e sem sufixo de URI (o caminho segue intacto), no loopback do SERVER.
    if len(re.findall(r"\bproxy_pass\b", conf)) != 1 or not re.search(r"\bproxy_pass http://127\.0\.0\.1:\d+;", block):
        found.append("o único `proxy_pass` do arquivo tem de estar nesse bloco, para http://127.0.0.1:<porta> sem caminho")
    for needle, why in (("proxy_http_version 1.1;", "HTTP/1.1"), ("proxy_set_header Upgrade $http_upgrade;", "Upgrade"),
                        ('proxy_set_header Connection "upgrade";', "Connection"), ("proxy_buffering off;", "sem armazenamento de quadros"),
                        ("limit_except GET", "só GET (o aperto)")):
        if needle not in block:
            found.append(f"falta `{needle}` ({why})")
    origins = re.findall(r"proxy_set_header\s+Origin\s+([^;]+);", conf)
    if origins != ["$http_origin"] or "proxy_set_header Origin $http_origin;" not in block:
        found.append("o `Origin` do navegador tem de seguir intacto (`proxy_set_header Origin $http_origin;`, nunca outro valor)")
    timeout = re.search(r"proxy_read_timeout\s+(\d+)s;", block)
    if not timeout or int(timeout.group(1)) < 660:
        found.append("`proxy_read_timeout` ausente ou abaixo de 660 s (o tempo ocioso da organização chega a 600 s)")
    # O ticket vai no primeiro quadro e a busca global leva texto em `?q=`: nenhum log com a URL completa, a query ou o corpo.
    for statement in re.findall(r"\b(?:log_format|access_log)\b[^;]*;", conf):
        if re.search(r"\$request_uri|\$request(?![_a-z])|\$args|\$query_string|\$is_args|\$request_body", statement):
            found.append(f"log com a URL completa ou a query: `{' '.join(statement.split())}`")
    return found


def static_proxy(report: Report, which=("oci", "deb")) -> None:
    """Conferência ESTÁTICA do proxy do terminal nos dois arquivos nginx, com controle positivo: defeitos plantados em memória (nada é
    gravado) TÊM de ser acusados, senão a regra não prova nada."""
    for key in which:
        label, rel = NGINX_CONFS[key]
        conf = (ROOT / rel).read_text(encoding="utf-8")
        report.check(f"nginx {label}: o proxy do WebSocket do terminal (07-T17) está conforme", not (found := ws_proxy_findings(conf)), "; ".join(found))
        plants = {
            "sem o bloco": conf.replace("/api/v1/terminal/ws", "/api/v1/outra"),
            "Origin reescrito": conf.replace("proxy_set_header Origin $http_origin;", "proxy_set_header Origin https://x.test;"),
            "sem Upgrade": conf.replace("proxy_set_header Upgrade $http_upgrade;", ""),
            "segundo proxy_pass (mais que esse caminho)": conf + "\nlocation /api/ { proxy_pass http://127.0.0.1:8080; }\n",
            "access_log com $request_uri": conf + "\naccess_log /x.log '$remote_addr $request_uri';\n",
            "log_format com $request": conf + "\nlog_format f '$request';\n",
            "timeout curto": conf.replace("proxy_read_timeout 700s;", "proxy_read_timeout 60s;"),
        }
        missed = [name for name, planted in plants.items() if planted != conf and not ws_proxy_findings(planted)]
        report.check(f"nginx {label}: controle positivo (7 defeitos plantados em memória, todos acusados)",
                     not missed and all(p != conf for p in plants.values()), "não acusados: " + ", ".join(missed))


def clean() -> None:
    podman("pod", "rm", "-f", PREFIX + "pod", check=False)
    for command, fmt, remove in ((["ps", "-a"], "{{.Names}}", ["rm", "-f", "-v"]), (["volume", "ls"], "{{.Name}}", ["volume", "rm", "-f"])):
        for name in text(podman(*command, "--format", fmt, check=False)).split():
            if name.startswith(PREFIX):
                podman(*remove, name, check=False)
    for image in (SERVER_IMAGE, WEB_IMAGE, WEB_APP_IMAGE, BUILDER_IMAGE, f"localhost/{PREFIX}canary:1"):
        podman("rmi", "-f", image, check=False)
    # O cache de compilação do estágio `builder` (`--mount=type=cache,id=tarantula-release-target`) NÃO é um volume do Podman (o `volume rm`
    # que havia aqui era um no-op): fica em `/var/tmp/buildah-cache-<uid>/<hash>` (dentro da máquina Podman no Windows/macOS), e nenhum
    # comando do `podman` o apaga. É de propósito: guarda a compilação incremental e é compartilhado entre trilhas. Para liberar o disco:
    # `podman machine ssh 'rm -rf /var/tmp/buildah-cache-$(id -u)'` (ou o mesmo `rm` no Linux), com nenhum build em curso.
    shutil.rmtree(WORK, ignore_errors=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["build", "verify", "clean"])
    parser.add_argument("what", nargs="?", default="all", choices=["server", "web", "all", "static"])
    args = parser.parse_args()
    if args.command == "verify" and args.what == "static":  # sem Podman nem imagens: só texto (compose e proxy do terminal)
        report = Report()
        static_compose(report)
        static_proxy(report)
        report.summary()
        return report.exit_code
    if shutil.which("podman") is None:
        sys.exit("IMPEDIDO: podman ausente")
    if args.command == "clean":
        clean()
        return 0
    if args.command == "build":
        if args.what in ("server", "all"):
            build_server()
        if args.what in ("web", "all"):
            build_web()
        return 0
    report = Report()
    if args.what in ("server", "all"):
        verify_server(report)
    if args.what in ("web", "all"):
        verify_web(report)
    if args.what == "all":
        static_compose(report)
    report.summary()
    return report.exit_code


if __name__ == "__main__":
    sys.exit(main())
