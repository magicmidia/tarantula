#!/usr/bin/env python3
"""Ensaio de restauração do Tarântula (07-T5): exercita `tarantula-server backup ...` de ponta a ponta em bancos
DESCARTÁVEIS e em loopback, e diz PASSA/FALHA por passo. Só biblioteca padrão; chama `psql` (o mesmo cliente do
PostgreSQL que traz `pg_dump`/`pg_restore`) com a senha no ambiente do filho, nunca em argumento.

Dois modos:

  --self-test        cria um banco de ORIGEM próprio, migra, semeia, faz o pacote e o restaura em outro banco, e confere:
                     pacote verificável e recusa de adulteração; restauração só em banco vazio; banco restaurado RETIDO
                     (`restore_hold` = held); mesmos dados; verificador banco x arquivos (limpo, ausente, limpo de novo);
                     segunda restauração no mesmo banco recusada.
  --package DIR      ensaia a restauração de um pacote REAL (de `backup create`) num banco novo e vazio: verifica, restaura,
                     confere retido e consistência. Não toca no banco de origem do pacote (nem o conhece).

Ambiente (nada disto vai para a linha de comando de ninguém):
  TARANTULA_DRILL_SUPERUSER_URL   papel privilegiado (cria/apaga os bancos do ensaio, faz o dump e a restauração)
  TARANTULA_DRILL_OWNER_URL       papel dono do schema (só no --self-test: aplica as migrações na origem)
  TARANTULA_DRILL_OWNER_ROLE      nome do papel dono dos bancos criados (padrão: o usuário de TARANTULA_DRILL_OWNER_URL,
                                  ou `tarantula_owner`)
  TARANTULA_PG_DUMP / TARANTULA_PG_RESTORE   caminhos dos programas (padrão: no PATH)

Guardas: só loopback; os bancos criados se chamam `tarantula_drill_<hex>_src|dst` e SÓ eles são apagados; nunca o banco de
um laboratório (`tarantula_lab`, `tarantula-ond01-visual-*`) nem qualquer outro. Limitação: o papel dono e os papéis de
runtime/recuperação do cluster precisam existir (é o mesmo preparo de uma instalação)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import secrets
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import unquote, urlsplit

LOOPBACK = {"127.0.0.1", "localhost", "::1"}
RESULTS: list[tuple[str, bool, str]] = []


def step(name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append((name, ok, detail))
    print(f"[{'PASSA' if ok else 'FALHA'}] {name}" + (f" ({detail})" if detail else ""), flush=True)
    return ok


class Url:
    """Uma URL `postgres://usuário:senha@host:porta/banco` desmontada; a senha só existe aqui e no ambiente do psql."""

    def __init__(self, text: str):
        parts = urlsplit(text)
        if parts.scheme not in ("postgres", "postgresql") or not parts.hostname or not parts.username:
            raise SystemExit("URL de banco inválida (esperado postgres://usuário:senha@127.0.0.1:porta/banco)")
        if parts.hostname not in LOOPBACK:
            raise SystemExit("o ensaio só roda em loopback (127.0.0.1, localhost ou ::1)")
        self.user, self.password = unquote(parts.username), unquote(parts.password or "")
        self.host, self.port = parts.hostname, parts.port or 5432
        self.database = parts.path.lstrip("/") or "postgres"

    def for_database(self, database: str) -> "Url":
        clone = object.__new__(Url)
        clone.__dict__.update(self.__dict__, database=database)
        return clone

    def text(self) -> str:
        from urllib.parse import quote

        host = f"[{self.host}]" if ":" in self.host else self.host
        return f"postgres://{quote(self.user, safe='')}:{quote(self.password, safe='')}@{host}:{self.port}/{self.database}"


def child_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Só o que o sistema operacional exige; nenhuma variável do operador (chaves, PG*, TARANTULA_*) vai ao filho."""
    keep = ("PATH", "SystemRoot", "SYSTEMROOT", "windir", "TEMP", "TMP", "TMPDIR", "LANG", "LC_ALL")
    env = {name: os.environ[name] for name in keep if name in os.environ}
    env.update(extra or {})
    return env


def psql(url: Url, sql: str) -> str:
    result = subprocess.run(
        ["psql", "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-h", url.host, "-p", str(url.port), "-U", url.user,
         "-d", url.database, "-c", sql],
        env=child_env({"PGPASSWORD": url.password}), capture_output=True, text=True, encoding="utf-8", timeout=120)
    if result.returncode != 0:
        raise RuntimeError(f"psql falhou: {result.stderr.strip().splitlines()[-1] if result.stderr.strip() else result.returncode}")
    return result.stdout.strip()


def server(binary: str, args: list[str], env: dict[str, str], cwd: Path) -> tuple[int, str, str]:
    result = subprocess.run([binary, *args], env=child_env(env), capture_output=True, text=True, encoding="utf-8",
                            cwd=cwd, timeout=900)
    return result.returncode, result.stdout, result.stderr


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


class Drill:
    def __init__(self, binary: str, superuser: Url, owner: Url | None, owner_role: str):
        self.binary, self.superuser, self.owner, self.owner_role = binary, superuser, owner, owner_role
        self.run_id = secrets.token_hex(4)
        self.created: list[str] = []
        self.work = Path(tempfile.mkdtemp(prefix="tarantula-drill-"))
        self.extra_env = {name: os.environ[name] for name in ("TARANTULA_PG_DUMP", "TARANTULA_PG_RESTORE") if name in os.environ}

    def database(self, label: str) -> str:
        name = f"tarantula_drill_{self.run_id}_{label}"
        psql(self.superuser, f'CREATE DATABASE "{name}" OWNER "{self.owner_role}" TEMPLATE template0')
        self.created.append(name)
        return name

    def cleanup(self) -> None:
        for name in reversed(self.created):
            # Só os bancos que ESTE ensaio criou (o prefixo é conferido de novo, por desconfiança).
            if name.startswith("tarantula_drill_"):
                try:
                    psql(self.superuser.for_database("postgres"), f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
                except Exception as error:  # noqa: BLE001 - o relatório já está escrito; o aviso basta
                    print(f"aviso: não consegui apagar {name}: {error}", file=sys.stderr)
        shutil.rmtree(self.work, ignore_errors=True)

    def backup(self, args: list[str], database_url: Url, variable: str) -> tuple[int, str, str]:
        return server(self.binary, ["backup", *args], {variable: database_url.text(), **self.extra_env}, self.work)

    def restore(self, package: Path, target: Url, artifacts_to: Path, pin: str | None) -> tuple[int, str, str]:
        args = ["restore", str(package), "--artifacts-to", str(artifacts_to)]
        if pin:
            args += ["--expect-manifest-sha256", pin]
        return self.backup(args, target, "TARANTULA_RESTORE_DATABASE_URL")

    def check_restored(self, target: Url, artifacts: Path) -> tuple[int, dict]:
        code, out, _ = self.backup(["check", "--restored", "--artifacts", str(artifacts)], target, "TARANTULA_RESTORE_DATABASE_URL")
        return code, json.loads(out) if out.strip().startswith("{") else {}

    # ------------------------------------------------------------------------------------------
    def rehearse_restore(self, package: Path, pin: str | None, source: Url | None, source_artifacts: Path | None) -> None:
        """Passos comuns: verificar, recusar adulteração, restaurar em banco vazio, retido, consistente."""
        code, out, err = server(self.binary, ["backup", "verify", str(package), *(["--expect-manifest-sha256", pin] if pin else [])], {}, self.work)
        step("pacote verifica (tamanhos e SHA-256 de cada parte; nada além do manifesto)", code == 0, err.strip() or out[:80])

        tampered = self.work / "tampered"
        shutil.copytree(package, tampered)
        dump = tampered / "database.dump"
        data = bytearray(dump.read_bytes())
        data[len(data) // 2] ^= 0xFF
        dump.write_bytes(bytes(data))
        code, out, _ = server(self.binary, ["backup", "verify", str(tampered)], {}, self.work)
        step("pacote adulterado (1 byte do dump) é recusado", code == 4 and "part_hash_mismatch" in out, f"saída {code}")

        target_name = self.database("dst")
        target = self.superuser.for_database(target_name)
        artifacts_to = self.work / "artifacts-dst"
        code, out, err = self.restore(tampered, target, artifacts_to, None)
        empty = psql(target, "SELECT count(*) FROM pg_namespace WHERE nspname = 'tarantula'") == "0"
        step("restauração do pacote adulterado é recusada e o destino continua vazio", code == 4 and empty and not artifacts_to.exists(), err.strip())

        code, out, err = self.restore(package, target, artifacts_to, pin)
        report = json.loads(out) if out.strip().startswith("{") else {}
        step("restauração em banco vazio conclui", code in (0, 3) and report.get("state") == "held", f"saída {code} {err.strip()}")
        held = psql(target, "SELECT state FROM tarantula.restore_hold") == "held"
        step("banco restaurado fica RETIDO (restore_hold = held)", held)
        owner = psql(target, "SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'tarantula.users'::regclass")
        step("dono do schema preservado (não privilegiado)", owner == self.owner_role, owner)
        live_sessions = psql(target, "SELECT count(*) FROM tarantula.sessions WHERE revoked_at IS NULL")
        step("nenhuma sessão ativa depois da restauração", live_sessions == "0", live_sessions)
        code, found = self.check_restored(target, artifacts_to)
        step("verificador banco x arquivos: sem ausentes", found.get("missing_total") == 0 and code in (0, 3), f"saída {code}, órfãos {found.get('orphans_total')}")

        if source is not None:
            same = all(psql(source, f"SELECT count(*) FROM tarantula.{table}") == psql(target, f"SELECT count(*) FROM tarantula.{table}")
                       for table in ("organizations", "config_artifacts", "users", "jobs"))
            step("mesmos dados na origem e no destino (organizações, artefatos, usuários, trabalhos)", same)

        code, _, err = self.restore(package, target, self.work / "artifacts-dst-2", pin)
        step("segunda restauração no mesmo banco é recusada (nunca sobre banco com dados)", code == 4 and "target_not_empty" in err, err.strip())

        # O verificador enxerga um arquivo que sumiu e volta a ficar limpo quando ele volta.
        blobs = sorted(artifacts_to.glob("config/blobs/*/*.tab"))
        if blobs:
            victim = blobs[0]
            saved = victim.read_bytes()
            victim.unlink()
            code, found = self.check_restored(target, artifacts_to)
            step("verificador acusa o artefato ausente (saída 4)", code == 4 and found.get("missing_total", 0) >= 1, f"saída {code}")
            victim.write_bytes(saved)
            code, found = self.check_restored(target, artifacts_to)
            step("devolvido o arquivo, o verificador não acusa ausente", found.get("missing_total") == 0, f"saída {code}")

    def self_test(self) -> None:
        if self.owner is None:
            raise SystemExit("--self-test precisa de TARANTULA_DRILL_OWNER_URL (o papel dono do schema, para migrar a origem)")
        source_name = self.database("src")
        source = self.superuser.for_database(source_name)
        code, out, err = server(self.binary, ["migrate"], {"TARANTULA_MIGRATION_DATABASE_URL": self.owner.for_database(source_name).text()}, self.work)
        if not step("origem migrada", code == 0, err.strip()):
            return
        org = psql(source, "INSERT INTO tarantula.organizations(name) VALUES ('ensaio') RETURNING id").splitlines()[0]
        root = self.work / "artifacts-src"
        organization_dir = root / "config" / "blobs" / hashlib.sha256(org.encode()).hexdigest()
        organization_dir.mkdir(parents=True)
        for index in range(3):
            artifact = secrets.token_bytes(16)
            (organization_dir / f"{artifact.hex()}.tab").write_bytes(b"TARCFG01" + secrets.token_bytes(64))
            psql(source, f"INSERT INTO tarantula.config_artifacts(id, organization_id, representation, sha256, size_bytes) "
                         f"VALUES ('\\x{artifact.hex()}', '{org}', 'raw', '\\x{secrets.token_bytes(32).hex()}', 10)")
        # O que nunca viaja: uma chave ao lado dos artefatos.
        (root / "master.key").write_text("CHAVE-NAO-VIAJA", encoding="utf-8")

        package = self.work / "package"
        code, out, err = self.backup(["create", "--out", str(package), "--artifacts", str(root)], source, "TARANTULA_BACKUP_DATABASE_URL")
        report = json.loads(out) if out.strip().startswith("{") else {}
        if not step("pacote criado", code == 0 and report.get("artifacts") == 3, err.strip() or f"saída {code}"):
            return
        leaked = any("CHAVE-NAO-VIAJA".encode() in path.read_bytes() for path in package.rglob("*") if path.is_file())
        step("a chave ao lado dos artefatos NÃO está no pacote", not leaked and not (package / "artifacts" / "master.key").exists())
        step("o pin impresso é o SHA-256 do manifesto", report.get("manifest_sha256") == sha256(package / "manifest.json"))
        self.rehearse_restore(package, report.get("manifest_sha256"), source, root)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--self-test", action="store_true")
    mode.add_argument("--package", type=Path)
    parser.add_argument("--pin", help="SHA-256 do manifesto registrado fora do pacote (com --package)")
    parser.add_argument("--bin", default=os.environ.get("TARANTULA_SERVER_BIN", "tarantula-server"))
    args = parser.parse_args()

    superuser_text = os.environ.get("TARANTULA_DRILL_SUPERUSER_URL")
    if not superuser_text:
        raise SystemExit("defina TARANTULA_DRILL_SUPERUSER_URL (papel privilegiado em loopback)")
    superuser = Url(superuser_text)
    owner = Url(os.environ["TARANTULA_DRILL_OWNER_URL"]) if os.environ.get("TARANTULA_DRILL_OWNER_URL") else None
    owner_role = os.environ.get("TARANTULA_DRILL_OWNER_ROLE") or (owner.user if owner else "tarantula_owner")
    binary = shutil.which(args.bin) or args.bin
    if not Path(binary).exists():
        raise SystemExit(f"binário do SERVER não encontrado: {args.bin}")

    drill = Drill(binary, superuser, owner, owner_role)
    try:
        if args.self_test:
            drill.self_test()
        else:
            if not (args.package / "manifest.json").is_file():
                raise SystemExit("o pacote não tem manifest.json")
            drill.rehearse_restore(args.package, args.pin, None, None)
    finally:
        drill.cleanup()
    failed = [name for name, ok, _ in RESULTS if not ok]
    print(f"\n{len(RESULTS) - len(failed)} passos passaram, {len(failed)} falharam")
    return 1 if failed or not RESULTS else 0


if __name__ == "__main__":
    sys.exit(main())
