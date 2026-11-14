#!/usr/bin/env python3
"""Orquestrador do gerador de carga (07-T8, DEC-015). So biblioteca padrao (DEC-012: Python so em ferramenta).

Monta um ambiente DESCARTAVEL em loopback (PostgreSQL e NATS em Podman, nomes `tarantula_load_*`; SERVER release nativo),
cria a frota virtual (PKI gerenciada real + inscricao real em `/agent/v1/enroll`), roda os perfis com o binario
`tarantula-loadgen`, mede o SERVER (CPU/RSS), o PostgreSQL (CPU/memoria do conteiner, tamanho de tabelas/indices) e grava
`.local/loadgen/results/*.json`. Nao toca em `tarantula_lab`, `tarantula-ond01-visual-*`, `tarantula_vfy_*` nem em rede real.

Uso (raiz do repositorio; defina CARGO_TARGET_DIR, ex.: C:/tarantula-target-p2b):
    python -X utf8 tools/loadgen/run.py build
    python -X utf8 tools/loadgen/run.py up
    python -X utf8 tools/loadgen/run.py fleet --agents 1000 [--orgs 10] [--assets-per-agent 5]
    python -X utf8 tools/loadgen/run.py profile funcional|escala|dados|cadencia|offline|reconexao|falha --agents 1000 [opcoes]
    python -X utf8 tools/loadgen/run.py report            # Markdown a partir de results/*.json
    python -X utf8 tools/loadgen/run.py down [--tudo]
    python -X utf8 tools/loadgen/run.py selftest

Codigos de saida: 0 ok; 1 verificacao do perfil FALHOU; 2 uso/ambiente. Nada que seja segredo e impresso.
"""

import argparse
import base64
import concurrent.futures
import ctypes
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from datetime import date, datetime
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]
BASE = RAIZ / ".local" / "loadgen"
RESULTADOS = BASE / "results"
# O SERVER RECUSA uma raiz de artefatos que o Windows deixa herdar escrita de "Usuarios autenticados" (o que acontece sob
# `C:\Repositorios`): a pasta dos artefatos vai para o perfil do usuario (so ele, SYSTEM e administradores). Apagada no `down`.
PRIVADO = Path(os.environ.get("LOADGEN_PRIVATE_DIR") or (Path(os.environ["LOCALAPPDATA"]) / "tarantula-loadgen" if os.name == "nt" else BASE / "private"))
EXE = ".exe" if os.name == "nt" else ""
LOOP = "127.0.0.1"
PREFIXO = os.environ.get("LOADGEN_PREFIX") or "tarantula_load_"  # outra trilha usa outro prefixo (ex.: tarantula_scale_) e nao colide no mesmo Podman
if not re.fullmatch(r"tarantula_[a-z0-9]+_", PREFIXO):
    raise SystemExit("LOADGEN_PREFIX deve ser tarantula_<nome>_ (minusculas e digitos)")
PG_CT, NATS_CT, PG_VOL = PREFIXO + "pg", PREFIXO + "nats", PREFIXO + "pgdata"
PG_IMAGE = "docker.io/library/postgres:18.6"
NATS_IMAGE = "docker.io/library/nats:2.15.1"
SUPER, OWNER, APP, RECOVERY = "load_super", "tarantula_owner", "load_app", "load_recovery"
MODELO = PREFIXO + "model"
# A/B: `profile --server-exe` roda outro binario do SERVER (copia por variante, sem recompilar entre execucoes) e `--server-env` acrescenta variaveis
# TARANTULA_* ao processo; o que foi usado vai para o resultado (`servidor`).
SERVER_OVERRIDE = {"exe": None, "env": {}, "pg_direto": False}


def ip_da_vm(informado: str) -> str:
    """IP IPv4 da VM do Podman (`wsl -d podman-machine-default -- ip -4 addr show eth0`), conferido com o `informado` (ou `auto`)
    e validado com `ipaddress`: privado, nem loopback nem nao especificado. Recusa se o informado difere do da VM."""
    c, o, e = sh(["wsl", "-d", "podman-machine-default", "--", "ip", "-4", "-o", "addr", "show", "eth0"], env=os.environ.copy(), timeout=30)
    m = re.search(r"inet (\d{1,3}(?:\.\d{1,3}){3})/", o)
    if c != 0 or not m:
        raise Erro("nao consegui obter o IP da VM do Podman por `wsl -d podman-machine-default -- ip -4 addr show eth0`")
    return validar_ip_vm(m.group(1), informado)


def validar_ip_vm(da_vm: str, informado: str) -> str:
    try:
        ip = ipaddress.IPv4Address(da_vm)
        digitado = None if informado == "auto" else ipaddress.IPv4Address(informado)
    except ValueError:
        raise Erro("IP invalido em --pg-direto-ip (use `auto` ou o IPv4 da VM)")
    if not ip.is_private or ip.is_loopback or ip.is_unspecified:
        raise Erro("o IP da VM nao e privado/nao-loopback: recusado (a publicacao so vale na rede NAT interna do host)")
    if digitado is not None and digitado != ip:
        raise Erro("--pg-direto-ip difere do IP da VM do Podman: recusado")
    return str(ip)


def pid_por_nome(nome: str):
    """PID do primeiro processo do Windows com esse nome (None se nao ha ou fora do Windows)."""
    if os.name != "nt":
        return None
    visto = _PID_CACHE.get(nome)
    if visto and time.time() - visto[1] < 10:  # o amostrador pergunta a cada segundo; `tasklist` e um processo novo
        return visto[0]
    c, o, _ = sh(["tasklist", "/FI", f"IMAGENAME eq {nome}", "/FO", "CSV", "/NH"], env=os.environ.copy(), timeout=20)
    m = re.search(r'^"[^"]+","(\d+)"', o, re.M)
    pid = int(m.group(1)) if c == 0 and m else None
    _PID_CACHE[nome] = (pid, time.time())
    return pid


_PID_CACHE: dict = {}


def servidor_no_resultado():
    """O SERVER como entra no JSON de resultado: o `--server-env` pode levar segredo, entao so os NOMES das variaveis (nunca os valores)."""
    return {"exe": str(SERVER_OVERRIDE["exe"] or exe("tarantula-server")).replace(str(RAIZ), "."), "env_extra_nomes": sorted(SERVER_OVERRIDE["env"])}


SENHA_RAIZ = "load-root-" + "x" * 8 + "-passphrase"  # so protege a raiz da PKI descartavel (>= 15 caracteres)

sys.path.insert(0, str(RAIZ / "tools"))

# Papeis do PostgreSQL: o MESMO SQL do `verificar.py` (um so lugar), com os nomes de login deste ambiente.
ROLES_SQL = """
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tarantula_runtime') THEN CREATE ROLE tarantula_runtime NOLOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tarantula_recovery') THEN
    CREATE ROLE tarantula_recovery NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tarantula_owner') THEN
    CREATE ROLE tarantula_owner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'load_app') THEN
    CREATE ROLE load_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS IN ROLE tarantula_runtime; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'load_recovery') THEN
    CREATE ROLE load_recovery LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS IN ROLE tarantula_recovery; END IF;
END $$;
ALTER ROLE load_app PASSWORD '{app}';
ALTER ROLE load_recovery PASSWORD '{recovery}';
ALTER ROLE tarantula_owner PASSWORD '{owner}';
"""


class Erro(Exception):
    """Ambiente indisponivel ou uso errado: sai com codigo 2 e diz o que falta."""


# --------------------------------------------------------------------------------------------------------------
# Utilitarios
# --------------------------------------------------------------------------------------------------------------
def say(msg=""):
    print(msg, flush=True)


def alvo() -> Path:
    t = os.environ.get("CARGO_TARGET_DIR")
    if not t:
        raise Erro("defina CARGO_TARGET_DIR (slot de build da trilha, ex.: C:/tarantula-target-p2b)")
    return Path(t)


def exe(nome: str, perfil="release") -> Path:
    return alvo() / perfil / f"{nome}{EXE}"


def limpo_env(extra=None) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("TARANTULA_")}
    env.update({"NO_COLOR": "1", "RUST_BACKTRACE": "0", "CARGO_TARGET_DIR": str(alvo())})
    env.update(extra or {})
    return env


def sh(cmd, env=None, cwd=RAIZ, timeout=900, entrada=None):
    try:
        r = subprocess.run([str(c) for c in cmd], cwd=cwd, env=env if env is not None else limpo_env(), input=entrada,
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"tempo esgotado ({timeout}s)"
    except OSError as e:
        return 127, "", f"nao executou: {e.__class__.__name__}"


def porta_livre() -> int:
    with socket.socket() as s:
        s.bind((LOOP, 0))
        return s.getsockname()[1]


def porta_aberta(p, timeout=0.5) -> bool:
    try:
        with socket.create_connection((LOOP, p), timeout=timeout):
            return True
    except OSError:
        return False


def podman(*args, entrada=None, check=True, timeout=300):
    exe_p = shutil.which("podman")
    if not exe_p:
        raise Erro("podman nao encontrado no PATH")
    c, o, e = sh([exe_p, *args], entrada=entrada, timeout=timeout)
    if check and c != 0:
        raise Erro(f"podman {' '.join(args[:3])} falhou: {(e or o).strip()[:300]}")
    return c, o, e


def totp(b32: str, em=None) -> str:
    key = base64.b32decode(b32)
    d = hmac.new(key, struct.pack(">Q", int((time.time() if em is None else em) // 30)), hashlib.sha1).digest()
    o = d[-1] & 0x0F
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def carregar_estado() -> dict | None:
    f = BASE / "state.json"
    return json.loads(f.read_text(encoding="utf-8")) if f.exists() else None


def gravar_estado(st: dict):
    BASE.mkdir(parents=True, exist_ok=True)
    (BASE / "state.json").write_text(json.dumps(st, indent=1), encoding="utf-8")


def estado() -> dict:
    st = carregar_estado()
    if not st:
        raise Erro("ambiente nao criado: rode `run.py up`")
    return st


def psql(sql: str, db="postgres", check=True) -> str:
    c, o, e = podman("exec", "-i", PG_CT, "psql", "-U", SUPER, "-d", db, "-v", "ON_ERROR_STOP=1", "-q", "-t", "-A",
                     "-F", "|", entrada=sql, check=False)
    if c != 0:
        if check:
            raise Erro(f"psql falhou: {(e or o).strip()[:300]}")
        return "\0" + (e or o)
    return o.strip()


def pg_url(st, papel, db, direto=False):
    chave = {OWNER: "owner", APP: "app", RECOVERY: "recovery", SUPER: "super"}[papel]
    if direto:
        d = st["pg"].get("direto")
        if not d:
            raise Erro("--pg-direto exige `up --pg-direto-ip IP` (PostgreSQL publicado no IP da VM do Podman)")
        return f"postgres://{papel}:{st['pg'][chave]}@{d['host']}:{d['port']}/{db}"
    return f"postgres://{papel}:{st['pg'][chave]}@{LOOP}:{st['pg']['port']}/{db}"


# --------------------------------------------------------------------------------------------------------------
# Medida de processo (Windows: kernel32; Unix: /proc). Sem dependencia externa.
# --------------------------------------------------------------------------------------------------------------
class ProcInfo:
    """CPU acumulada (s), conjunto de trabalho (MiB), alcas e threads de um PID."""

    def __init__(self, pid: int):
        self.pid = pid
        self.h = None
        if os.name == "nt":
            k = ctypes.WinDLL("kernel32", use_last_error=True)
            k.OpenProcess.restype = ctypes.c_void_p
            self.k = k
            self.h = k.OpenProcess(0x1000 | 0x0400, False, pid)  # QUERY_LIMITED_INFORMATION | QUERY_INFORMATION

    def amostra(self) -> dict | None:
        if os.name == "nt":
            if not self.h:
                return None
            from ctypes import wintypes

            class PMC(ctypes.Structure):
                _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t),
                            ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPagedPoolUsage", ctypes.c_size_t), ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaNonPagedPoolUsage", ctypes.c_size_t), ("PagefileUsage", ctypes.c_size_t),
                            ("PeakPagefileUsage", ctypes.c_size_t)]
            m = PMC()
            m.cb = ctypes.sizeof(m)
            if not self.k.K32GetProcessMemoryInfo(ctypes.c_void_p(self.h), ctypes.byref(m), m.cb):
                return None
            t = [wintypes.FILETIME() for _ in range(4)]
            if not self.k.GetProcessTimes(ctypes.c_void_p(self.h), *[ctypes.byref(x) for x in t]):
                return None
            ft = lambda f: ((f.dwHighDateTime << 32) | f.dwLowDateTime) / 1e7
            handles = wintypes.DWORD()
            self.k.GetProcessHandleCount(ctypes.c_void_p(self.h), ctypes.byref(handles))
            return {"cpu_s": ft(t[2]) + ft(t[3]), "rss_mib": m.WorkingSetSize / 2**20, "private_mib": m.PagefileUsage / 2**20,
                    "handles": handles.value}
        try:
            stat = Path(f"/proc/{self.pid}/stat").read_text().rsplit(")", 1)[1].split()
            tck = os.sysconf("SC_CLK_TCK")
            rss = int(re.search(r"VmRSS:\s+(\d+)", Path(f"/proc/{self.pid}/status").read_text()).group(1)) / 1024
            return {"cpu_s": (int(stat[11]) + int(stat[12])) / tck, "rss_mib": rss, "private_mib": rss,
                    "handles": len(os.listdir(f"/proc/{self.pid}/fd"))}
        except (OSError, AttributeError, IndexError):
            return None

    def fecha(self):
        if os.name == "nt" and self.h:
            self.k.CloseHandle(ctypes.c_void_p(self.h))
            self.h = None


def resumo_amostras(rows: list, chave_cpu="cpu_pct", chave_mem="rss_mib") -> dict:
    """Pico/media/p95 de CPU (percentual de UM nucleo; >100 = varios nucleos) e memoria."""
    out = {}
    for ch in (chave_cpu, chave_mem):
        v = sorted(r[ch] for r in rows if r.get(ch) is not None)
        if v:
            out[ch] = {"avg": round(sum(v) / len(v), 1), "p95": round(v[min(len(v) - 1, int(len(v) * 0.95))], 1), "max": round(v[-1], 1)}
    return out


def dur_s(texto: str) -> float:
    """`cpu_time` do podman (`1h18m43.9s`, `36.5s`, `466.288ms`) em segundos."""
    t, total = texto.strip(), 0.0
    for valor, unidade in re.findall(r"([\d.]+)(ms|h|m|s)", t):
        total += float(valor) * {"h": 3600, "m": 60, "s": 1, "ms": 0.001}[unidade]
    return total


class Amostrador(threading.Thread):
    """A cada segundo: SERVER e gerador (CPU/RSS/alcas); a cada ~5 s: conteineres (podman stats) e conexoes do banco."""

    def __init__(self, pids: dict, db: str | None):
        super().__init__(daemon=True)
        self.pids, self.db, self.parar = pids, db, threading.Event()
        self.linhas: list = []
        self.pg: list = []
        self._ultimo: dict = {}
        self._pg_ultimo: dict = {}
        self.esperas: dict = {}  # evento de espera do PostgreSQL -> soma de sessoes ativas nele, ao longo das amostras
        self.n_esperas = 0
        self.t0 = time.time()

    def run(self):
        info: dict = {}
        proximo_pg = 0.0
        while not self.parar.wait(1.0):
            now = time.time()
            linha = {"t": round(now - self.t0, 1)}
            for nome, pidf in self.pids.items():
                pid = pidf() if callable(pidf) else pidf
                if not pid:
                    continue
                if nome not in info or info[nome].pid != pid:
                    info[nome] = ProcInfo(pid)
                    self._ultimo.pop(nome, None)
                a = info[nome].amostra()
                if not a:
                    continue
                ant = self._ultimo.get(nome)
                if ant:
                    linha[f"{nome}_cpu_pct"] = round(100.0 * (a["cpu_s"] - ant[0]) / max(now - ant[1], 1e-3), 1)
                self._ultimo[nome] = (a["cpu_s"], now)
                linha[f"{nome}_rss_mib"] = round(a["rss_mib"], 1)
                linha[f"{nome}_handles"] = a["handles"]
            self.linhas.append(linha)
            if now >= proximo_pg:
                proximo_pg = now + 2
                try:
                    self.pg.append(self.amostra_pg(now - self.t0))
                except Exception:  # amostragem nunca derruba a medicao
                    pass
        for p in info.values():
            p.fecha()

    def amostra_pg(self, t) -> dict:
        c, o, _ = podman("stats", "--no-stream", "--format", "json", PG_CT, NATS_CT, check=False, timeout=30)
        out = {"t": round(t, 1)}
        for r in json.loads(o or "[]"):
            nome = "pg" if r["name"] == PG_CT else "nats"
            # `cpu_percent` do podman e uma media de janela curta e instavel: o CPU real vem da DIFERENCA do tempo acumulado.
            tempo = dur_s(r["cpu_time"])
            ant = self._pg_ultimo.get(nome)
            if ant and t > ant[1]:
                out[f"{nome}_cpu_pct"] = round(100.0 * (tempo - ant[0]) / (t - ant[1]), 1)
            self._pg_ultimo[nome] = (tempo, t)
            mem = r["mem_usage"].split("/")[0].strip()
            mult = {"kB": 1 / 1024, "MB": 1, "GB": 1024, "B": 1 / 2**20}
            for u in ("kB", "MB", "GB", "B"):
                if mem.endswith(u):
                    out[f"{nome}_mem_mib"] = round(float(mem[: -len(u)]) * mult[u], 1)
                    break
        if self.db:
            r = psql(f"SELECT count(*) FILTER (WHERE state='active'), count(*) FILTER (WHERE state='idle in transaction'), count(*) FROM pg_stat_activity WHERE datname='{self.db}'", check=False)
            if not r.startswith("\0"):
                a, i, n = r.split("|")
                out.update({"pg_conn_active": int(a), "pg_conn_idle_in_tx": int(i), "pg_conn_total": int(n)})
            w = psql("SELECT state||'/'||coalesce(wait_event_type,'CPU')||':'||coalesce(wait_event,'-'), count(*) FROM pg_stat_activity "
                     f"WHERE datname='{self.db}' AND state IN ('active','idle in transaction') AND pid<>pg_backend_pid() GROUP BY 1", check=False)
            if not w.startswith(chr(0)):
                self.n_esperas += 1
                for linha in w.splitlines():
                    k, _, n = linha.rpartition("|")
                    self.esperas[k] = self.esperas.get(k, 0) + int(n)
        return out


# --------------------------------------------------------------------------------------------------------------
# build
# --------------------------------------------------------------------------------------------------------------
def cargo(*args, cwd=RAIZ, timeout=3600):
    c, o, e = sh([shutil.which("cargo") or "cargo", *args], cwd=cwd, timeout=timeout)
    if c != 0:
        raise Erro("cargo falhou: " + "\n".join((e or o).strip().splitlines()[-15:]))
    return o + e


def helper_dir() -> Path:
    h = BASE / "helper"
    origem = RAIZ / "docs" / "desenvolvimento" / "lab-visual" / "lab-helper"
    (h / "src").mkdir(parents=True, exist_ok=True)
    toml = (origem / "Cargo.toml").read_text(encoding="utf-8").replace('"../../../../Tarantula-SERVER"', json.dumps(str(RAIZ / "Tarantula-SERVER").replace("\\", "/")))
    (h / "Cargo.toml").write_text(toml, encoding="utf-8")
    shutil.copy(origem / "src" / "main.rs", h / "src" / "main.rs")
    shutil.copy(RAIZ / "Cargo.lock", h / "Cargo.lock")
    return h


def cmd_build(_a):
    alvo()
    say("compilando SERVER (release)...")
    cargo("build", "--release", "--offline", "-p", "tarantula-server")
    shutil.copy(RAIZ / "Cargo.lock", RAIZ / "tools" / "loadgen" / "Cargo.lock")
    say("compilando tarantula-loadgen (release)...")
    cargo("build", "--release", "--offline", "--manifest-path", RAIZ / "tools" / "loadgen" / "Cargo.toml")
    say("compilando o auxiliar de bootstrap (copia do lab-helper, release)...")
    cargo("build", "--release", "--offline", "--manifest-path", helper_dir() / "Cargo.toml")
    for n in ("tarantula-server", "tarantula-loadgen", "tarantula-lab-helper"):
        if not exe(n).exists():
            raise Erro(f"{n} nao foi gerado em {alvo()}")
    say("build ok")


# --------------------------------------------------------------------------------------------------------------
# up / down: PostgreSQL e NATS descartaveis
# --------------------------------------------------------------------------------------------------------------
def cmd_up(a):
    c, o, _ = podman("ps", "-a", "--format", "{{.Names}}")
    have = set(o.split())
    st = carregar_estado()
    if st and PG_CT in have and NATS_CT in have:
        for n in (PG_CT, NATS_CT):
            podman("start", n, check=False)
    else:
        for n in (PG_CT, NATS_CT):
            if n in have:
                podman("rm", "-f", "-t", "2", n, check=False)
        podman("volume", "rm", "-f", PG_VOL, check=False)
        for img in (PG_IMAGE, NATS_IMAGE):
            if podman("image", "exists", img, check=False)[0] != 0:
                raise Erro(f"imagem {img} ausente localmente (este script nunca baixa imagens)")
        st = {"pg": {"port": porta_livre(), "super": secrets.token_hex(20), "owner": secrets.token_hex(20), "app": secrets.token_hex(20),
                     "recovery": secrets.token_hex(20)}, "nats": {"port": porta_livre()},
              "keys": {k: secrets.token_hex(32) for k in ("totp", "artifact", "pki", "package")},
              "ports": {"http": porta_livre(), "grpc": porta_livre(), "enroll": porta_livre()}, "criado": time.time()}
        gravar_estado(st)
        env = BASE / "pg.env.tmp"
        env.write_text(f"POSTGRES_USER={SUPER}\nPOSTGRES_PASSWORD={st['pg']['super']}\nPOSTGRES_DB=postgres\n", encoding="ascii")
        try:
            # Padroes do PostgreSQL (fsync LIGADO, commit sincrono): o SERVER ja forca `synchronous_commit = on` no evento.
            # Unico ajuste: conexoes e memoria compativeis com a carga (o pool do SERVER tem 32).
            ip_vm = getattr(a, "pg_direto_ip", None)
            if ip_vm:
                # O IP vem da propria VM (nunca so do que foi digitado); so ele recebe a publicacao, nunca 0.0.0.0.
                ip_vm = ip_da_vm(ip_vm)
                st["pg"]["direto"] = {"host": ip_vm, "port": porta_livre()}
                gravar_estado(st)
            podman("run", "-d", "--pull=never", "--name", PG_CT, "--shm-size=512m", "-p", f"{LOOP}:{st['pg']['port']}:5432",
                   *(["-p", f"{ip_vm}:{st['pg']['direto']['port']}:5432"] if ip_vm else []),
                   "-v", f"{PG_VOL}:/var/lib/postgresql", "--env-file", str(env), PG_IMAGE,
                   "-c", "max_connections=200", "-c", "shared_buffers=1GB",
                   *(["-c", "shared_preload_libraries=pg_stat_statements"] if getattr(a, "pg_stat", False) else []))
        finally:
            env.unlink(missing_ok=True)
        podman("run", "-d", "--pull=never", "--name", NATS_CT, "-p", f"{LOOP}:{st['nats']['port']}:4222", NATS_IMAGE, "-js", "-sd", "/data")
    for _ in range(120):
        if podman("exec", PG_CT, "pg_isready", "-U", SUPER, check=False)[0] == 0 and porta_aberta(st["nats"]["port"]):
            break
        time.sleep(1)
    else:
        raise Erro("PostgreSQL/NATS nao ficaram prontos em 120 s")
    p = st["pg"]
    psql(ROLES_SQL.format(app=p["app"], recovery=p["recovery"], owner=p["owner"]))
    garantir_modelo(st)
    say(f"ambiente pronto: PostgreSQL 127.0.0.1:{p['port']}, NATS 127.0.0.1:{st['nats']['port']}, banco-modelo {MODELO}")


def garantir_modelo(st):
    if psql(f"SELECT 1 FROM pg_database WHERE datname='{MODELO}'") == "1":
        return
    psql(f'CREATE DATABASE "{MODELO}" OWNER {OWNER};')
    c, o, e = sh([exe("tarantula-server"), "migrate"], env=limpo_env({"TARANTULA_MIGRATION_DATABASE_URL": pg_url(st, OWNER, MODELO)}), timeout=900)
    if c != 0:
        psql(f'DROP DATABASE IF EXISTS "{MODELO}" WITH (FORCE);', check=False)
        raise Erro("migrate falhou (binario desatualizado? rode `build`): " + (e or o).strip()[-300:])
    psql(f"ALTER DATABASE \"{MODELO}\" ALLOW_CONNECTIONS false;")
    say("banco-modelo migrado")


def cmd_down(a):
    c, o, _ = podman("ps", "-a", "--format", "{{.Names}}", check=False)
    for n in (PG_CT, NATS_CT):
        if n in o.split():
            podman("rm", "-f", "-t", "2", n, check=False)
    podman("volume", "rm", "-f", PG_VOL, check=False)
    for d in ("fleets", "run", "run-fleet", "helper", "pki"):
        shutil.rmtree(BASE / d, ignore_errors=True)
    shutil.rmtree(PRIVADO, ignore_errors=True)
    for f in ("state.json", "pg.env.tmp"):
        (BASE / f).unlink(missing_ok=True)
    if a.tudo:
        shutil.rmtree(BASE, ignore_errors=True)
    say("ambiente removido (contêineres, volume, frotas, PKI, estado)" + ("; resultados tambem" if a.tudo else "; resultados mantidos em .local/loadgen/results"))


# --------------------------------------------------------------------------------------------------------------
# PKI (operador + gerenciada) e TLS do SERVER
# --------------------------------------------------------------------------------------------------------------
def openssl() -> str:
    p = shutil.which("openssl")
    for cand in (p, r"C:\Program Files\Git\mingw64\bin\openssl.exe", r"C:\Program Files\Git\usr\bin\openssl.exe"):
        if cand and Path(cand).exists():
            return cand
    raise Erro("openssl nao encontrado (so gera o certificado TLS do SERVER descartavel)")


def garantir_pki(st) -> Path:
    d = BASE / "pki"
    if (d / "ok").exists():
        return d
    shutil.rmtree(d, ignore_errors=True)
    d.mkdir(parents=True)
    o = openssl()

    def ssl(*args):
        c, out, err = sh([o, *args], cwd=d, env=os.environ.copy())
        if c != 0:
            raise Erro("openssl: " + (err or out)[-200:])
    ec = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    ssl("req", "-x509", *ec, "-keyout", "ca.key", "-out", "ca.pem", "-subj", "/CN=Load-Operator-CA", "-days", "30",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    ssl("req", "-new", *ec, "-keyout", "server.key", "-out", "server.csr", "-subj", "/CN=localhost")
    (d / "server.ext").write_text("basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n")
    ssl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-out", "server.pem", "-days", "30", "-extfile", "server.ext")
    srv, raiz = exe("tarantula-server"), d / "root"
    envk = limpo_env({"TARANTULA_PKI_KEY": st["keys"]["pki"]})
    for args, ent in ((["pki", "init-root", "--dir", raiz], f"{SENHA_RAIZ}\n{SENHA_RAIZ}\n"),
                      (["pki", "init-intermediate", "--dir", d / "srv"], None)):
        c, out, err = sh([srv, *args], env=envk, entrada=ent)
        if c != 0:
            raise Erro("pki: " + (err or out)[-300:])
    c, out, err = sh([srv, "pki", "sign-intermediate", "--root-dir", raiz, "--csr", d / "srv" / "intermediate.csr.pem", "--out", d / "signed.pem", "--days", "30"],
                     env=envk, entrada=SENHA_RAIZ + "\n")
    if c != 0:
        raise Erro("pki sign: " + (err or out)[-300:])
    c, out, err = sh([srv, "pki", "import-intermediate", "--dir", d / "srv", "--cert", d / "signed.pem", "--root-cert", raiz / "root.cert.pem"], env=envk)
    if c != 0:
        raise Erro("pki import: " + (err or out)[-300:])
    (d / "ok").write_text("ok")
    return d


# --------------------------------------------------------------------------------------------------------------
# SERVER
# --------------------------------------------------------------------------------------------------------------
class Servidor:
    """O SERVER real (release) sobre um banco; reinicia como um gerenciador de servico faria (`vigia`)."""

    def __init__(self, st, db, pki: Path, run: Path):
        self.st, self.db, self.pki, self.run = st, db, pki, run
        self.proc = None
        self.eventos: list = []  # (t_unix, texto): quedas, subidas
        self.vigia_ativo = False
        self._thread = None
        run.mkdir(parents=True, exist_ok=True)
        self.helper_env()

    def helper_env(self):
        h = exe("tarantula-lab-helper")
        bl = self.run / "blocklist"
        c, pub, e = sh([h, "blocklist", bl])
        if c != 0:
            raise Erro("blocklist: " + e[-200:])
        self.senha, self.seg = secrets.token_urlsafe(24), base64.b32encode(secrets.token_bytes(20)).decode()
        self.base_env = {
            "TARANTULA_TOTP_KEY": self.st["keys"]["totp"], "TARANTULA_ARTIFACT_KEY": self.st["keys"]["artifact"],
            "TARANTULA_PKI_KEY": self.st["keys"]["pki"], "TARANTULA_PACKAGE_SIGNING_KEY": self.st["keys"]["package"],
            "TARANTULA_PASSWORD_BLOCKLIST_PATH": str(bl / "blocklist.txt"), "TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY": pub.strip(),
        }

    def env(self):
        p = self.st["ports"]
        e = dict(self.base_env)
        e.update({
            "TARANTULA_DATABASE_URL": pg_url(self.st, APP, self.db, SERVER_OVERRIDE["pg_direto"]),
            "TARANTULA_SERVER_BIND": f"{LOOP}:{p['http']}", "TARANTULA_AGENT_BIND": f"{LOOP}:{p['grpc']}",
            "TARANTULA_ENROLL_BIND": f"{LOOP}:{p['enroll']}",
            "TARANTULA_AGENT_TLS_CERT": str(self.pki / "server.pem"), "TARANTULA_AGENT_TLS_KEY": str(self.pki / "server.key"),
            "TARANTULA_PKI_DIR": str(self.pki / "srv"), "TARANTULA_NATS_URL": f"nats://{LOOP}:{self.st['nats']['port']}",
            "TARANTULA_ARTIFACT_DIR": str(PRIVADO / "artifacts"), "TARANTULA_GIT_EXPORT_DIR": str(PRIVADO / "git-export"),
        })
        e.update(SERVER_OVERRIDE["env"])
        return limpo_env(e)

    def bootstrap_admin(self):
        c, o, e = sh([exe("tarantula-lab-helper"), "bootstrap-admin"], env=limpo_env({
            **self.base_env, "LAB_DATABASE_URL": pg_url(self.st, APP, self.db), "LAB_ADMIN_USERNAME": "load.admin",
            "LAB_ADMIN_DISPLAY_NAME": "Carga", "LAB_ADMIN_PASSWORD": self.senha, "LAB_ADMIN_TOTP_BASE32": self.seg,
            "LAB_RECOVERY_MATERIAL_FILE": str(self.run / "rm.txt")}))
        if c != 0:
            raise Erro("bootstrap do administrador falhou: " + e[-200:])

    def iniciar(self, espera=90) -> float:
        """Sobe o processo e espera HTTP pronto E gRPC/enroll aceitando; devolve os segundos ate ficar pronto."""
        t0 = time.time()
        log = open(self.run / "server.log", "ab")
        self.proc = subprocess.Popen([str(SERVER_OVERRIDE["exe"] or exe("tarantula-server")), "serve"], cwd=self.run, env=self.env(), stdout=log, stderr=log)
        self.eventos.append((time.time(), "server_iniciado"))
        p = self.st["ports"]
        while time.time() - t0 < espera:
            if self.proc.poll() is not None:
                raise Erro("serve terminou: " + (self.run / "server.log").read_text(errors="replace")[-400:])
            if porta_aberta(p["http"]) and porta_aberta(p["grpc"]) and porta_aberta(p["enroll"]):
                try:
                    if http_json("GET", p["http"], "/healthz/ready")[0] == 200:
                        self.eventos.append((time.time(), "server_pronto"))
                        return time.time() - t0
                except OSError:
                    pass
            time.sleep(0.25)
        raise Erro(f"SERVER nao ficou pronto em {espera} s")

    def pid(self):
        return self.proc.pid if self.proc and self.proc.poll() is None else None

    def matar(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait()
        self.eventos.append((time.time(), "server_morto"))

    def vigia(self):
        """Gerenciador de servico emulado: se o SERVER sair sozinho (falha fechada), sobe de novo apos 2 s."""
        self.vigia_ativo = True

        def laco():
            while self.vigia_ativo:
                if self.proc and self.proc.poll() is not None and self.vigia_ativo:
                    self.eventos.append((time.time(), f"server_saiu_sozinho_codigo_{self.proc.returncode}"))
                    time.sleep(2)
                    for _ in range(30):
                        if not self.vigia_ativo:
                            return
                        try:
                            self.iniciar(espera=60)
                            break
                        except Erro:
                            time.sleep(2)
                time.sleep(0.5)
        self._thread = threading.Thread(target=laco, daemon=True)
        self._thread.start()

    def parar(self):
        self.vigia_ativo = False
        self.matar()


def http_json(metodo, porta, caminho, corpo=None, token=None, chave=None, conn=None, timeout=60):
    c = conn or http.client.HTTPConnection(LOOP, porta, timeout=timeout)
    h = {"Accept": "application/json"}
    dados = None
    if corpo is not None:
        dados = json.dumps(corpo)
        h["Content-Type"] = "application/json"
    if token:
        h["Authorization"] = f"Bearer {token}"
    if chave:
        h["Idempotency-Key"] = chave
    try:
        c.request(metodo, caminho, body=dados, headers=h)
        r = c.getresponse()
        raw = r.read()
    finally:
        if conn is None:
            c.close()
    try:
        return r.status, (json.loads(raw) if raw else None)
    except ValueError:
        return r.status, None


def entrar_como(porta, usuario, senha, seg) -> str:
    for tentativa in range(2):
        s, j = http_json("POST", porta, "/api/v1/auth/login", {"username": usuario, "password": senha, "totp": totp(seg)})
        if s == 200:
            return j["token"]
        time.sleep(30 - (time.time() % 30) + 0.5)  # o passo TOTP do bootstrap/login anterior ainda vale
    raise Erro(f"login recusado ({s})")


def entrar(srv: Servidor) -> str:
    return entrar_como(srv.st["ports"]["http"], "load.admin", srv.senha, srv.seg)


class Api:
    """Cliente do administrador com uma conexao keep-alive por thread."""

    def __init__(self, porta, token):
        self.porta, self.token, self.local = porta, token, threading.local()

    def req(self, metodo, caminho, corpo=None, chave=None):
        for tentativa in range(4):
            c = getattr(self.local, "c", None)
            if c is None:
                c = self.local.c = http.client.HTTPConnection(LOOP, self.porta, timeout=60)
            try:
                return http_json(metodo, self.porta, "/api/v1" + caminho, corpo, self.token, chave, conn=c)
            except (OSError, http.client.HTTPException):
                self.local.c = None
                time.sleep(0.2 * (tentativa + 1))
        return 0, None


# --------------------------------------------------------------------------------------------------------------
# Frota: organizacoes, grants, inscricao real, ativos e agendas de status
# --------------------------------------------------------------------------------------------------------------
def pasta_frota(n, orgs, apa) -> Path:
    return BASE / "fleets" / f"f{n}-o{orgs}-a{apa}"


def nome_db_frota(n, orgs, apa) -> str:
    return f"{PREFIXO}f{n}o{orgs}a{apa}"


def novo_banco(st, nome, modelo=MODELO):
    psql(f'DROP DATABASE IF EXISTS "{nome}" WITH (FORCE);')
    for _ in range(60):
        r = psql(f'CREATE DATABASE "{nome}" OWNER {OWNER} TEMPLATE "{modelo}";', check=False)
        if not r.startswith("\0"):
            return
        if "being accessed" not in r:
            raise Erro("CREATE DATABASE falhou: " + r[:200])
        time.sleep(1)
    raise Erro("modelo ocupado")


def em_pool(n, f, itens, rotulo, passo=2000):
    ok, falhas, t0 = 0, 0, time.time()
    with concurrent.futures.ThreadPoolExecutor(n) as ex:
        for i, r in enumerate(ex.map(f, itens)):
            if r:
                ok += 1
            else:
                falhas += 1
            if (i + 1) % passo == 0:
                say(f"  {rotulo}: {i + 1}/{len(itens)} ({time.time() - t0:.0f}s)")
    return ok, falhas, time.time() - t0


def aplicar_server_env(pares):
    """`--server-env TARANTULA_NOME=valor` (repetivel): acrescenta ao ambiente do SERVER; so o nome vai para o resultado."""
    for par in pares or []:
        k, _, v = par.partition("=")
        if not k.startswith("TARANTULA_") or not v:
            raise Erro(f"--server-env espera TARANTULA_NOME=valor (recebido {k!r})")
        SERVER_OVERRIDE["env"][k] = v


def cmd_fleet(a):
    aplicar_server_env(getattr(a, "server_env", None))
    st, n, orgs, apa = estado(), a.agents, a.orgs, a.assets_per_agent
    if orgs > n:
        raise Erro("--orgs maior que --agents")
    pasta = pasta_frota(n, orgs, apa)
    meta_f = pasta / "meta.json"
    if meta_f.exists() and json.loads(meta_f.read_text())["pronta"] and not a.refazer:
        say(f"frota {pasta.name} ja pronta")
        return json.loads(meta_f.read_text())
    retomar = getattr(a, "retomar", False)
    if not retomar:
        shutil.rmtree(pasta, ignore_errors=True)
        pasta.mkdir(parents=True)
    pki = garantir_pki(st)
    db = nome_db_frota(n, orgs, apa)
    if not retomar:
        novo_banco(st, db)
    srv = Servidor(st, db, pki, BASE / "run-fleet")
    meta = {"pronta": False, "agentes": n, "organizacoes": orgs, "ativos_por_agente": apa, "banco": db}
    try:
        if retomar:
            # Inscricao ja feita (fleet.jsonl completo); so faltam ativos e agendas. As credenciais do administrador daquela execucao se perderam:
            # cria-se um banco-sombra com um administrador de credenciais conhecidas e copia-se so o hash da senha e o segredo TOTP cifrado.
            linhas0 = [l for l in (pasta / "fleet.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
            if len(linhas0) != n:
                raise Erro(f"retomar: fleet.jsonl tem {len(linhas0)} de {n} AGENTs")
            sombra = PREFIXO + "sombra"
            novo_banco(st, sombra)
            sh_srv = Servidor(st, sombra, pki, BASE / "run-sombra")
            sh_srv.senha, sh_srv.seg = srv.senha, srv.seg
            sh_srv.base_env = srv.base_env
            sh_srv.bootstrap_admin()
            r = psql("SELECT password_hash || '|' || encode(encrypted_totp_secret,'hex') FROM tarantula.users WHERE username='load.admin'", sombra)
            ph, _, seg_hex = r.rpartition("|")
            psql(f"UPDATE tarantula.users SET password_hash='{ph}', encrypted_totp_secret=decode('{seg_hex}','hex'), last_totp_step=-1 WHERE username='load.admin'", db)
            psql(f'DROP DATABASE IF EXISTS "{sombra}" WITH (FORCE);', check=False)
            meta["enroll"] = {"enrolled": n, "retomado": True, "nota": "inscricao feita na execucao anterior (a medida de tempo esta no relatorio)"}
        else:
            srv.bootstrap_admin()
        meta["server_ready_s"] = round(srv.iniciar(), 2)
        meta["admin"] = {"password": srv.senha, "totp": srv.seg}  # banco descartavel de laboratorio (em .local)
        (pasta / "meta-parcial.json").write_text(json.dumps(meta), encoding="utf-8")
        api = Api(st["ports"]["http"], entrar(srv))
        org_ids = []
        for k in range(0 if retomar else orgs):
            s, j = api.req("POST", "/organizations", {"name": f"Carga {k:03d}"}, f"load-org-{k}")
            if s != 201:
                raise Erro(f"criar organizacao: {s}")
            org_ids.append(j["id"])
        if not retomar:
            say(f"{orgs} organizacoes; emitindo {n} grants de inscricao")

        def grant(i):
            s, j = api.req("POST", f"/organizations/{org_ids[i % orgs]}/agent-enrollment-grants", {"expires_in_seconds": 86400}, f"load-grant-{i}")
            return (i, org_ids[i % orgs], j["enrollment_token"]) if s in (200, 201) else None
        c, e = 0, ""
        if not retomar:
            with concurrent.futures.ThreadPoolExecutor(16) as ex:
                grants = list(ex.map(grant, range(n)))
            if any(g is None for g in grants):
                raise Erro("falha ao emitir grants")
            with open(pasta / "tokens.jsonl", "w", encoding="utf-8") as f:
                for i, org, tok in grants:
                    f.write(json.dumps({"org": org, "token": tok}) + "\n")
            say(f"inscrevendo {n} AGENTs pelo /agent/v1/enroll real ({a.per_min}/min; teto global do SERVER: 600/min)")
            t0 = time.time()
            c, o, e = sh([exe("tarantula-loadgen"), "enroll", "--tokens", pasta / "tokens.jsonl", "--out", pasta / "fleet.jsonl", "--ca", pki / "ca.pem",
                          "--addr", f"{LOOP}:{st['ports']['enroll']}", "--per-min", a.per_min, "--concurrency", "32"], timeout=int(n / max(a.per_min, 1) * 60 * 2) + 600)
            (pasta / "tokens.jsonl").unlink(missing_ok=True)  # grants gastos: nada a guardar
            resumo = json.loads(o.strip().splitlines()[-1]) if o.strip() else {}
            meta["enroll"] = resumo
            say(f"  inscricao: {resumo} em {time.time() - t0:.0f}s")
        linhas = [json.loads(l) for l in (pasta / "fleet.jsonl").read_text(encoding="utf-8").splitlines() if l.strip()]
        if c != 0 or len(linhas) != n:
            raise Erro(f"inscricao incompleta: {len(linhas)}/{n} ({(e or '')[-200:]})")
        # A sessao do administrador (15 min de inatividade) nao sobrevive a uma inscricao longa: entra de novo.
        api = Api(st["ports"]["http"], entrar(srv))
        # ativos e agendas de status (API real; o SERVER le o IP de gerencia do ativo)
        base_ip = [0]
        lock = threading.Lock()
        ativos = [(m["i"], m["id"], m["org"], k) for m in linhas for k in range(apa)]

        def ativo(t):
            i, agent, org, k = t
            with lock:
                base_ip[0] += 1
                seq = base_ip[0]
            ip = f"10.{(seq >> 16) & 255}.{(seq >> 8) & 255}.{seq & 255}"
            s, j = api.req("POST", f"/organizations/{org}/assets", {
                "hostname": f"lg-{i:05d}-{k}.load.test", "display_name": f"Ativo {i}-{k}", "management_ip": ip, "vendor": "Carga", "platform": "sintetico",
                "model": f"M{i % 50}", "asset_role": "acesso", "environment": "homologacao", "criticality": "baixa", "status": "active", "tags": [f"g{i % 20}"]},
                f"load-asset-{i}-{k}")
            if s != 201:
                falhas_status[s] = falhas_status.get(s, 0) + 1
            return (agent, org, j["id"]) if s == 201 else None
        falhas_status: dict = {}
        say(f"criando {len(ativos)} ativos pela API")
        t0 = time.time()
        with concurrent.futures.ThreadPoolExecutor(16) as ex:
            criados = list(ex.map(ativo, ativos))
        meta["ativos"] = {"criados": sum(1 for c in criados if c), "falhas": sum(1 for c in criados if not c), "segundos": round(time.time() - t0, 1)}
        if meta["ativos"]["falhas"]:
            raise Erro(f"falha ao criar ativos: {meta['ativos']}; status HTTP das falhas {falhas_status}")
        agora = int(time.time())

        def agenda(t):
            agent, org, asset = t
            s, _ = api.req("POST", f"/organizations/{org}/status-schedules", {
                "agent_instance_id": agent, "asset_id": asset, "port": 22, "interval_seconds": 60, "next_due_at_unix_seconds": agora + 60,
                "expires_at_unix_seconds": agora + 30 * 86400, "timeout_millis": 1000}, f"load-sch-{asset}")
            return s == 201
        say(f"criando {len(criados)} agendas de status (60 s) pela API")
        ok, falhas, seg = em_pool(16, agenda, criados, "agendas")
        meta["agendas"] = {"criadas": ok, "falhas": falhas, "segundos": round(seg, 1)}
        if falhas:
            raise Erro(f"falha ao criar agendas: {meta['agendas']}")
        meta["pronta"] = True
    finally:
        srv.parar()
    # o banco-fonte da frota nao pode ter conexao ao ser usado como modelo
    meta["tamanho_banco_mib"] = round(int(psql(f"SELECT pg_database_size('{db}')")) / 2**20, 1)
    psql(f"ALTER DATABASE \"{db}\" ALLOW_CONNECTIONS false;")
    meta_f.write_text(json.dumps(meta, indent=1), encoding="utf-8")
    say("frota pronta: " + json.dumps({k: v for k, v in meta.items() if k != "admin"}))  # as credenciais do banco descartavel ficam so em meta.json
    return meta


# --------------------------------------------------------------------------------------------------------------
# Perfis
# --------------------------------------------------------------------------------------------------------------
PERFIS = {
    # nome: (descricao, parametros do gerador por padrao, injecao de falha)
    "funcional": ("Smoke ponta a ponta: toda a frota sincroniza, todo evento recebe recibo, todo ativo reflete o status.",
                  {"sync-secs": 15, "ramp-secs": 15, "duration-secs": 60, "drain-secs": 60, "status-interval-secs": 10, "hold-secs": 0}),
    "escala": ("Escala central: sessoes de 30 s (como o AGENT real), 5 ativos por AGENT com status a cada 60 s, 1 sessao NOVA por AGENT por ciclo.",
               {"sync-secs": 30, "ramp-secs": 30, "duration-secs": 180, "drain-secs": 60, "hold-secs": 0}),
    "escala-aberta": ("Escala central com a sessao mantida aberta ate o proximo ciclo (AGENT com terminal em `standby`): N fluxos simultaneos.",
                      {"sync-secs": 30, "ramp-secs": 30, "duration-secs": 180, "drain-secs": 60, "hold-secs": 25}),
    "dados": ("Dados: um evento opaco de 50 KiB por AGENT a cada 60 s alem do status (teto do evento: 64 KiB).",
              {"sync-secs": 30, "ramp-secs": 30, "duration-secs": 180, "drain-secs": 60, "data-bytes": 51200, "data-every-secs": 60}),
    "cadencia-1min": ("Cadencia de status a cada 1 min por ativo.", {"sync-secs": 30, "ramp-secs": 30, "duration-secs": 240, "drain-secs": 60, "status-interval-secs": 60}),
    "cadencia-5min": ("Cadencia de status a cada 5 min por ativo.", {"sync-secs": 30, "ramp-secs": 30, "duration-secs": 600, "drain-secs": 60, "status-interval-secs": 300}),
    "offline": ("Offline: todos os AGENTs ficam isolados 60 s com 200 eventos acumulados cada; ao voltar, reenviam parada-e-espera.",
                {"sync-secs": 30, "ramp-secs": 30, "duration-secs": 150, "drain-secs": 900, "offline-at-secs": 60, "offline-for-secs": 60, "offline-backlog": 200,
                 "status-interval-secs": 60}),
    "reconexao": ("Reconexao em massa: no instante 60 s TODOS os AGENTs abrem sessao ao mesmo tempo (sem o espalhamento de fase do ciclo).",
                  {"sync-secs": 30, "ramp-secs": 30, "duration-secs": 120, "drain-secs": 60, "storm-at-secs": 60, "status-interval-secs": 20}),
    "dados-artefato": ("Dados pelo canal de artefatos: jobs de coleta (3 representacoes de --collect-bytes cada) aceitos pela API real, dispatch, ticket, "
                       "envio em blocos, commit duravel e ingestao da versao de configuracao.",
                       {"sync-secs": 30, "ramp-secs": 30, "duration-secs": 120, "drain-secs": 600, "collect-bytes": 262144, "sync-timeout-secs": 120}),
    "cadencia-config": ("Cadencia de configuracao por agenda (`--cfg-interval-secs`, minimo 60 s): o slot vence com TODA a frota devida; cada AGENT reivindica a ocorrencia "
                        "(`ScheduleOccurrenceClaim`) de cada ativo e envia 3 representacoes de `collect-bytes`. Mede o pico do slot, nao a carga continua.",
                        {"sync-secs": 30, "ramp-secs": 30, "duration-secs": 360, "drain-secs": 900, "collect-bytes": 65536, "sync-timeout-secs": 120}),
    "falha": ("Falha e recuperacao: SERVER morto (kill) aos 90 s, PostgreSQL reiniciado aos 200 s, NATS reiniciado aos 310 s; integridade ao fim.",
              {"sync-secs": 30, "ramp-secs": 30, "duration-secs": 420, "drain-secs": 180, "status-interval-secs": 30}),
}
FALHAS_PADRAO = [(90, "server"), (200, "pg"), (310, "nats")]


def maquina() -> dict:
    ram = None
    try:
        if os.name == "nt":
            class M(ctypes.Structure):
                _fields_ = [("l", ctypes.c_ulong), ("u", ctypes.c_ulong), ("total", ctypes.c_ulonglong)] + [(f"x{i}", ctypes.c_ulonglong) for i in range(6)]
            m = M()
            m.l = ctypes.sizeof(m)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
            ram = round(m.total / 2**30, 1)
        else:
            ram = round(int(re.search(r"MemTotal:\s+(\d+)", Path("/proc/meminfo").read_text()).group(1)) / 2**20, 1)
    except Exception:
        pass
    cpu = platform.processor()
    if os.name == "nt":
        c, o, _ = sh(["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_Processor | Select-Object -First 1).Name"])
        cpu = o.strip() or cpu
    c, rc, _ = sh(["rustc", "-V"])
    c, git, _ = sh(["git", "rev-parse", "--short", "HEAD"])
    c, pm, _ = podman("machine", "inspect", check=False)
    vm = {}
    try:
        r = json.loads(pm)[0]["Resources"]
        vm = {"cpus": r["CPUs"], "memoria_mib_configurada": r["Memory"]}
    except Exception:
        pass
    c, vmem, _ = podman("machine", "ssh", "free -m | awk '/Mem:/{print $2}'", check=False)
    if vmem.strip().isdigit():
        vm["memoria_mib_real_da_vm"] = int(vmem.strip())
    return {"so": platform.platform(), "cpu": cpu, "nucleos_logicos": os.cpu_count(), "ram_gib": ram, "python": platform.python_version(),
            "rustc": rc.strip(), "git_head": git.strip(), "podman": podman("--version", check=False)[1].strip(), "podman_vm": vm,
            "perfil_de_build": "release", "imagens": {"postgres": PG_IMAGE, "nats": NATS_IMAGE}}


def tamanhos(db) -> dict:
    out = {"banco_mib": round(int(psql(f"SELECT pg_database_size('{db}')", db)) / 2**20, 2)}
    rows = psql("SELECT c.relname, c.relkind, pg_total_relation_size(c.oid), c.reltuples::bigint FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace "
                "WHERE n.nspname='tarantula' AND c.relkind IN ('r','p') ORDER BY pg_total_relation_size(c.oid) DESC LIMIT 12", db)
    out["maiores_tabelas"] = [{"tabela": r.split("|")[0], "total_mib_com_indices": round(int(r.split("|")[2]) / 2**20, 2), "linhas_estimadas": int(r.split("|")[3])}
                              for r in rows.splitlines() if r]
    rows = psql("SELECT c.relname, t.relname, pg_relation_size(c.oid) FROM pg_index i JOIN pg_class c ON c.oid=i.indexrelid JOIN pg_class t ON t.oid=i.indrelid "
                "JOIN pg_namespace n ON n.oid=t.relnamespace WHERE n.nspname='tarantula' ORDER BY pg_relation_size(c.oid) DESC LIMIT 8", db)
    out["maiores_indices"] = [{"indice": r.split("|")[0], "tabela": r.split("|")[1], "mib": round(int(r.split("|")[2]) / 2**20, 2)} for r in rows.splitlines() if r]
    return out


def sql_top(db, n=25) -> list:
    """As consultas de maior tempo total (pg_stat_statements), sem valores de parametro; so o inicio do texto."""
    rows = psql("SELECT calls, round(total_exec_time::numeric,0), round(mean_exec_time::numeric,3), rows, left(CASE WHEN toplevel THEN '' ELSE '[interna] ' END || regexp_replace(query, '[[:space:]]+', ' ', 'g'), 120) "
                f"FROM pg_stat_statements WHERE dbid=(SELECT oid FROM pg_database WHERE datname='{db}') ORDER BY total_exec_time DESC LIMIT {n}", db)
    out = []
    for r in rows.splitlines():
        c, tot, mean, rw, q = (r.split("|", 4) + [""] * 5)[:5]
        out.append({"chamadas": int(c), "total_ms": float(tot), "media_ms": float(mean), "linhas": int(rw), "consulta": q})
    return out


def varreduras(db, n=6) -> list:
    """As tabelas do esquema com mais linhas lidas por varredura sequencial (contadores do clone, zerados na criacao): `seq_tup_read` alto com `idx_scan` baixo
    e o sinal de consulta sem indice (hipotese de escala a medir, nao a presumir)."""
    rows = psql("SELECT relname, seq_scan, seq_tup_read, coalesce(idx_scan,0), n_live_tup FROM pg_stat_user_tables WHERE schemaname='tarantula' "
                f"ORDER BY seq_tup_read DESC LIMIT {n}", db)
    return [dict(zip(("tabela", "seq_scan", "seq_tup_read", "idx_scan", "linhas_vivas"), (r.split("|")[0], *(int(x) for x in r.split("|")[1:])))) for r in rows.splitlines() if r]


def estat_db(db) -> dict:
    # active/idle_in_transaction/session_time (ms acumulados de TODAS as sessoes do banco): o tempo que as conexoes do pool passaram executando, esperando o
    # SERVER dentro da transacao e vivas; `sessions` conta as conexoes abertas (churn do pool: muito acima do tamanho do pool = reconexoes).
    r = psql(f"SELECT xact_commit,xact_rollback,blks_read,blks_hit,tup_inserted,tup_updated,tup_deleted,deadlocks,temp_files,sessions,round(active_time),round(idle_in_transaction_time),round(session_time) FROM pg_stat_database WHERE datname='{db}'")
    ch = ["xact_commit", "xact_rollback", "blks_read", "blks_hit", "tup_inserted", "tup_updated", "tup_deleted", "deadlocks", "temp_files", "sessions", "active_time_ms", "idle_in_tx_time_ms", "session_time_ms"]
    return dict(zip(ch, (int(x) for x in r.split("|"))))


def tamanho_pasta(p: Path) -> dict:
    n = total = 0
    for dp, _, fs in os.walk(p):
        for f in fs:
            n += 1
            try:
                total += os.path.getsize(os.path.join(dp, f))
            except OSError:
                pass
    return {"arquivos": n, "mib": round(total / 2**20, 2)}


def injetar(srv: Servidor, st, lg_inicio: float, falhas: list, registro: list):
    """Thread de falhas: cada item (segundos desde o inicio do gerador, alvo)."""
    for t, quem in falhas:
        espera = lg_inicio + t - time.time()
        if espera > 0:
            time.sleep(espera)
        ini = time.time()
        if quem == "server":
            srv.matar()  # o `vigia` (gerenciador de servico emulado) o sobe de novo; aqui so se espera ficar pronto
            for _ in range(240):
                time.sleep(0.5)
                if srv.pid() and porta_aberta(st["ports"]["grpc"]):
                    break
        elif quem in ("pg", "nats"):
            podman("restart", "-t", "1", PG_CT if quem == "pg" else NATS_CT, check=False, timeout=120)
            alvo_porta = st["pg"]["port"] if quem == "pg" else st["nats"]["port"]
            for _ in range(120):
                if porta_aberta(alvo_porta):
                    break
                time.sleep(0.5)
            if quem == "pg":
                for _ in range(120):
                    if podman("exec", PG_CT, "pg_isready", "-U", SUPER, check=False)[0] == 0:
                        break
                    time.sleep(0.5)
        registro.append({"alvo": quem, "inicio_s": round(ini - lg_inicio, 1), "fim_s": round(time.time() - lg_inicio, 1), "duracao_s": round(time.time() - ini, 1)})


def analisar_recuperacao(rel: dict, registro: list) -> list:
    """Por falha injetada, sobre a linha do tempo do gerador (1 s): a janela perturbada vai do inicio da falha ate o ULTIMO segundo, nos 75 s
    seguintes, com erro de sessao ou sem nenhuma sessao OK (o PostgreSQL reiniciado pode derrubar o SERVER segundos depois: a janela o inclui)."""
    tl = rel["timeline"]
    ok = {r[0]: r[1] for r in tl}
    err = {r[0]: r[2] for r in tl}
    out = []
    for f in registro:
        ini = int(f["inicio_s"])
        antes = sorted(ok.get(t, 0) for t in range(max(int(rel["warmup_secs"]), ini - 40), ini))
        base = antes[len(antes) // 2] if antes else 0
        janela = range(ini, min(ini + 75, len(tl)))
        ruins = [t for t in janela if err.get(t, 0) > 0 or (base > 0 and ok.get(t, 0) == 0)]
        fim_perturbacao = (max(ruins) + 1 - ini) if ruins else 0
        out.append({**f, "sessoes_ok_por_s_antes": base, "segundos_sem_sessao_ok": sum(1 for t in janela if base > 0 and ok.get(t, 0) == 0),
                    "sessoes_com_erro_na_janela": sum(err.get(t, 0) for t in janela), "janela_perturbada_s": fim_perturbacao})
    return out


# O gargalo medido em 13/11/2026 (docs/arquitetura/ond07/07-T8-carga.md): `operation_package_snapshot` le `agent_status_schedules` por
# (agent_instance_id, organization_id) e o unico indice com esse prefixo era PARCIAL (`WHERE status = 'active'`): varredura sequencial da tabela
# inteira a cada sessao. A migracao 0540 criou o indice; `--sem-indice` o remove do clone descartavel para reproduzir o "antes" (o produto e as migracoes
# nao mudam) e ANALYZE deixa as estatisticas como estariam em producao.
SEM_INDICE = "DROP INDEX tarantula.agent_status_schedules_by_agent; ANALYZE tarantula.agent_status_schedules;"


def cmd_profile(a):
    st = estado()
    nome = a.nome
    if nome not in PERFIS:
        raise Erro(f"perfil desconhecido: {nome} (use {', '.join(PERFIS)})")
    descr, params = PERFIS[nome]
    params = dict(params)
    for chave in ("sync-secs", "duration-secs", "drain-secs", "hold-secs", "ramp-secs", "status-interval-secs", "data-bytes", "data-every-secs",
                  "offline-backlog", "minor", "src-ips", "collect-bytes", "sync-timeout-secs", "reuse-channel"):
        v = getattr(a, chave.replace("-", "_"), None)
        if v is not None:
            params[chave] = v
    aplicar_server_env(a.server_env)
    SERVER_OVERRIDE["pg_direto"] = bool(getattr(a, "pg_direto", False))
    if a.server_exe:
        SERVER_OVERRIDE["exe"] = Path(a.server_exe).resolve()
        if not SERVER_OVERRIDE["exe"].is_file():
            raise Erro(f"--server-exe nao existe: {a.server_exe}")
    tam = a.fleet_agents or a.agents  # a frota pode ser maior que a parte usada (ex.: 5k dos 20k): o banco carrega a frota inteira
    if tam < a.agents:
        raise Erro("--fleet-agents menor que --agents")
    meta = cmd_fleet(argparse.Namespace(agents=tam, orgs=a.orgs, assets_per_agent=a.assets_per_agent, per_min=a.per_min, refazer=False))
    pki = garantir_pki(st)
    pasta = pasta_frota(tam, a.orgs, a.assets_per_agent)
    db = f"{PREFIXO}r{secrets.token_hex(3)}"
    modelo_frota = nome_db_frota(tam, a.orgs, a.assets_per_agent)
    say(f"[{nome}] clonando a frota ({meta['tamanho_banco_mib']} MiB) para {db}")
    novo_banco(st, db, modelo_frota)
    if a.sem_indice:
        # So no clone descartavel deste perfil: reproduz o "antes" da migracao 0540 (o produto e as migracoes ficam como estao).
        psql(SEM_INDICE, db)
        say(f"[{nome}] variante: SEM o indice da migracao 0540 no clone (reproduz o estado anterior)")
    if a.pg_stat:
        psql("CREATE EXTENSION IF NOT EXISTS pg_stat_statements", db)
        psql("SELECT pg_stat_statements_reset()", db)
    run = BASE / "run"
    shutil.rmtree(run, ignore_errors=True)
    # Artefatos de uma execucao interrompida (mesmas organizacoes e ids de evento) fariam o SERVER recusar o reenvio como EVENT_CONFLICT
    # (observado em 13/11/2026: 7 147 recusas definitivas num perfil que seguiu uma execucao morta): comeca sempre de uma pasta limpa.
    shutil.rmtree(PRIVADO / "artifacts", ignore_errors=True)
    srv = Servidor(st, db, pki, run)
    amostrador = None
    resultado = {"perfil": nome, "descricao": descr, "agentes": a.agents, "organizacoes": a.orgs, "ativos_por_agente": a.assets_per_agent, "agentes_na_frota": tam, "variante": "sem-indice-0540" if a.sem_indice else "produto-como-esta",
                 "data": datetime.now().isoformat(timespec="seconds"), "maquina": maquina(), "frota": meta, "params_gerador": params,
                 "servidor": servidor_no_resultado(), "pg_direto": SERVER_OVERRIDE["pg_direto"]}
    try:
        resultado["server_pronto_s"] = round(srv.iniciar(), 2)
        pids = {"server": srv.pid}
        for nome_proc in a.amostrar_processo or []:
            pids[re.sub(r"\W", "_", nome_proc.lower().removesuffix(".exe"))] = (lambda n=nome_proc: pid_por_nome(n))
        amostrador = Amostrador(pids, db)
        stats0 = estat_db(db)
        out = BASE / "run" / f"{nome}-{a.agents}.json"
        cmdline = [exe("tarantula-loadgen"), "run", "--fleet", pasta / "fleet.jsonl", "--ca", pki / "ca.pem", "--server", f"https://{LOOP}:{st['ports']['grpc']}",
                   "--server-name", "localhost", "--out", out, "--label", f"{nome}-{a.agents}",
                   "--count", str(a.agents)]
        for k, v in params.items():
            cmdline += [f"--{k}", str(v)]
        resultado["comando_gerador"] = " ".join(str(c) for c in cmdline).replace(str(RAIZ), ".")
        if nome == "cadencia-config":
            # criada ANTES do gerador: o pacote que cada AGENT recebe na 1a sessao ja traz a agenda; o slot vence depois da rampa
            criar_agendas_config(srv, st, meta, db, a, a.cfg_interval_secs, int(time.time()) + params.get("ramp-secs", 30) + 75, resultado)
        srv.vigia()
        params.pop("jobs-per-org", None)
        lg = subprocess.Popen([str(c) for c in cmdline], stdout=subprocess.PIPE, stderr=open(run / "loadgen.err", "w"), text=True, env=limpo_env())
        pids["loadgen"] = lg.pid
        amostrador.start()
        inicio = time.time()
        linha = lg.stdout.readline()
        if linha.startswith("START "):
            inicio = int(linha.split()[1]) / 1000.0
        registro: list = []
        thr = None
        coleta = None
        if nome == "dados-artefato":
            coleta = threading.Thread(target=criar_coletas, args=(srv, st, meta, db, a, inicio + params.get("ramp-secs", 30) + 5, resultado), daemon=True)
            coleta.start()
        if nome == "falha":
            thr = threading.Thread(target=injetar, args=(srv, st, inicio, a.falhas or FALHAS_PADRAO, registro), daemon=True)
            thr.start()
        saida, _ = lg.communicate(timeout=params.get("ramp-secs", 30) + params["duration-secs"] + params["drain-secs"] + 900)
        if thr:
            thr.join(timeout=300)
        if coleta:
            coleta.join(timeout=60)
        amostrador.parar.set()
        amostrador.join(timeout=15)
        if lg.returncode != 0:
            raise Erro("gerador terminou com codigo " + str(lg.returncode) + ": " + (run / "loadgen.err").read_text()[-300:])
        rel = json.loads(out.read_text(encoding="utf-8"))
        resultado["gerador"] = rel
        resultado["server"] = resumo_amostras([r for r in amostrador.linhas if "server_cpu_pct" in r], "server_cpu_pct", "server_rss_mib")
        resultado["server"]["handles_max"] = max((r.get("server_handles", 0) for r in amostrador.linhas), default=0)
        for k in list(pids):
            if k not in ("server", "loadgen"):
                resultado[f"processo_{k}"] = resumo_amostras([r for r in amostrador.linhas if f"{k}_cpu_pct" in r], f"{k}_cpu_pct", f"{k}_rss_mib")
        resultado["gerador_processo"] = resumo_amostras([r for r in amostrador.linhas if "loadgen_cpu_pct" in r], "loadgen_cpu_pct", "loadgen_rss_mib")
        resultado["postgres_conteiner"] = resumo_amostras(amostrador.pg, "pg_cpu_pct", "pg_mem_mib")
        resultado["postgres_conexoes"] = {"ativas_max": max((r.get("pg_conn_active", 0) for r in amostrador.pg), default=0),
                                          "total_max": max((r.get("pg_conn_total", 0) for r in amostrador.pg), default=0)}
        resultado["postgres_esperas_medias"] = {k: round(v / max(amostrador.n_esperas, 1), 2) for k, v in sorted(amostrador.esperas.items(), key=lambda kv: -kv[1])[:8]}
        resultado["nats_conteiner"] = resumo_amostras(amostrador.pg, "nats_cpu_pct", "nats_mem_mib")
        resultado["amostras"] = amostrador.linhas[:: max(1, len(amostrador.linhas) // 600)]
        resultado["amostras_conteineres"] = amostrador.pg
        resultado["eventos_do_server"] = [{"t": round(t - inicio, 1), "evento": e} for t, e in srv.eventos]
        if registro:
            resultado["falhas_injetadas"] = analisar_recuperacao(rel, registro)
        srv.vigia_ativo = False
        s1 = estat_db(db)
        resultado["banco_delta"] = {k: s1[k] - stats0[k] for k in s1}
        resultado["tabelas"] = tamanhos(db)
        resultado["varreduras_sequenciais"] = varreduras(db)
        if a.pg_stat:
            resultado["sql_top"] = sql_top(db)
        resultado["artefatos_em_disco"] = tamanho_pasta(PRIVADO / "artifacts")
        resultado["verificacoes"] = verificar(rel, db, a, nome, params, resultado)
    finally:
        if amostrador:
            amostrador.parar.set()
        srv.parar()
        psql(f'DROP DATABASE IF EXISTS "{db}" WITH (FORCE);', check=False)
        shutil.rmtree(PRIVADO / "artifacts", ignore_errors=True)
        shutil.rmtree(PRIVADO / "git-export", ignore_errors=True)
    RESULTADOS.mkdir(parents=True, exist_ok=True)
    f = RESULTADOS / f"{datetime.now():%Y%m%d-%H%M%S}-{nome}-{a.agents}{'-semidx' if a.sem_indice else ''}{a.sufixo}.json"
    f.write_text(json.dumps(resultado, indent=1), encoding="utf-8")
    imprimir(resultado)
    say(f"resultado: {f}")
    return 0 if all(v["ok"] for v in resultado["verificacoes"]) else 1


MODELO_COLETA = {
    "schema": "tarantula.model/v1", "id": "load-ssh-dump", "identity": {"vendor": "Carga", "platform": "sintetico", "family": "f"},
    "transports": [{"kind": "ssh"}],
    "flows": {"dump": {"transport": "ssh", "capability": "config.collect", "steps": [
        {"op": "send", "text": "show running-config"}, {"op": "capture", "name": "config", "until": "[A-Za-z0-9_-]+# ?$"}]}},
    "capabilities": ["config.collect"]}


def preparar_acesso(srv: Servidor, st, meta, db, usuario: str, papel: str):
    """Publica o modelo de coleta (console) e devolve (API entrando como `usuario`, sha256 do modelo). Coletar e operar equipamento exige uma
    concessao explicita ate do administrador (DEC-126 #4), dada por OUTRO administrador: cria o usuario, vincula as organizacoes com o `papel`,
    concede `collection.run` (escopo da organizacao) e entra como ele."""
    arq = srv.run / "modelo.json"
    arq.write_text(json.dumps(MODELO_COLETA), encoding="utf-8")
    c, o, e = sh([exe("tarantula-server"), "models", "publish", arq], env=limpo_env({"TARANTULA_RECOVERY_DATABASE_URL": pg_url(st, RECOVERY, db)}))
    m = re.search(r"sha256 ([0-9a-f]{64})", o)
    if c != 0 or not m:
        raise Erro("publicar modelo: " + (e or o)[-200:])
    srv.senha, srv.seg = meta["admin"]["password"], meta["admin"]["totp"]
    adm = Api(st["ports"]["http"], entrar(srv))
    senha, seg = secrets.token_urlsafe(24), base64.b32encode(secrets.token_bytes(20)).decode()
    s, j = adm.req("POST", "/users", {"username": usuario, "email": None, "display_name": "Carga " + papel, "password": senha,
                                      "totp_secret_base32": seg, "totp_code": totp(seg), "is_global_administrator": False}, f"load-user-{usuario}")
    if s not in (200, 201):
        raise Erro(f"criar {usuario} => {s} {json.dumps(j)[:160]}")
    for org in sorted({r for r in psql("SELECT DISTINCT organization_id FROM tarantula.assets", db).splitlines() if r}):
        s, jm = adm.req("POST", f"/organizations/{org}/memberships", {"username": usuario, "role": papel}, f"load-mb-{usuario}-{org}")
        if s not in (200, 201):
            raise Erro(f"vincular {usuario} => {s} {json.dumps(jm)[:160]}")
        s, jg = adm.req("POST", f"/organizations/{org}/operator-grants", {"user_id": j["id"], "capability": "collection.run", "scope": {"kind": "organization"},
                                                                       "valid_until_unix_seconds": int(time.time()) + 6 * 3600, "reason": "carga 07-T8"}, f"load-gr-{usuario}-{org}")
        if s != 201:
            raise Erro(f"conceder collection.run => {s} {json.dumps(jg)[:160]}")
    return Api(st["ports"]["http"], entrar_como(st["ports"]["http"], usuario, senha, seg)), m.group(1)


def criar_coletas(srv: Servidor, st, meta, db, a, em_unix: float, resultado: dict):
    """Pede, pela API real, 1 coleta por AGENT em `jobs-per-org` AGENTs de cada organizacao (perfil `dados-artefato`)."""
    try:
        api, modelo = preparar_acesso(srv, st, meta, db, "load.operador", "operator")
        rows = psql("SELECT organization_id, id FROM (SELECT organization_id, id, row_number() OVER (PARTITION BY organization_id ORDER BY hostname) rn FROM tarantula.assets "
                    "WHERE hostname LIKE '%-0.load.test') t WHERE rn <= " + str(a.jobs_per_org), db).splitlines()
        grupos: dict = {}
        for r in rows:
            org, aid = r.split("|")
            grupos.setdefault(org, []).append(aid)
        espera = em_unix - time.time()
        if espera > 0:
            time.sleep(espera)
        pedidas = 0
        for org, ids in grupos.items():
            for i in range(0, len(ids), 200):
                s, j = api.req("POST", f"/organizations/{org}/collections", {"model_sha256": modelo, "filter": {"asset_ids": ids[i:i + 200]}}, f"load-col-{org}-{i}")
                if s != 202:
                    raise Erro(f"POST collections => {s} {json.dumps(j)[:200]}")
                pedidas += len(ids[i:i + 200])
        resultado["coletas_pedidas"] = pedidas
    except Exception as ex:  # a verificacao do perfil acusa a ausencia
        resultado["coletas_erro"] = f"{ex.__class__.__name__}: {ex}"


def criar_agendas_config(srv: Servidor, st, meta, db, a, intervalo: int, comeca_em: int, resultado: dict):
    """Perfil `cadencia-config`: agendas de configuracao (intervalo `intervalo`) por organizacao e etiqueta. A ancora do intervalo e o instante da criacao: o 1o slot e criacao + intervalo.
    Quem executa e o AGENT (`ScheduleOccurrenceClaim`), nao o SERVER: o gerador reivindica a ocorrencia quando o slot vence."""
    api, modelo = preparar_acesso(srv, st, meta, db, "load.admorg", "organization_administrator")
    rows = psql("SELECT DISTINCT organization_id, jsonb_array_elements_text(tags) FROM tarantula.assets", db).splitlines()
    n = 0
    for r in rows:
        org, tag = r.split("|")
        s, j = api.req("POST", f"/organizations/{org}/schedules", {
            "name": f"cfg-{tag}", "kind": "config", "model_sha256": modelo, "filter": {"tag": tag}, "cadence": {"type": "interval", "seconds": intervalo},
            "valid_for_seconds": 7 * 86400}, f"load-sch-{org}-{tag}")
        if s != 201:
            raise Erro(f"POST schedules => {s} {json.dumps(j)[:240]}")
        n += 1
    resultado["agendas_de_config"] = {"criadas": n, "intervalo_s": intervalo, "primeiro_slot_unix": int(time.time()) + intervalo}


def verificar(rel, db, a, nome, params, res) -> list:
    """Checagens de negocio sobre o que o perfil prometeu; cada uma diz o valor medido (nada presumido)."""
    v = []

    def chk(rotulo, ok, detalhe):
        v.append({"verificacao": rotulo, "ok": bool(ok), "detalhe": detalhe})
    recibos = int(psql("SELECT count(*) FROM tarantula.agent_event_receipts", db))
    chk("todo evento criado recebeu recibo (nenhum pendente no fim)", rel["events_pending_at_end"] == 0 and rel["events_created"] == rel["events_confirmed"],
        f"criados {rel['events_created']}, confirmados {rel['events_confirmed']}, pendentes no fim {rel['events_pending_at_end']}")
    chk("recibos no banco == eventos confirmados (sem perda e sem duplicata)", recibos == rel["events_confirmed"],
        f"banco {recibos}, gerador {rel['events_confirmed']}")
    chk("nenhum evento rejeitado de forma definitiva", rel["events_dropped_non_retryable"] == 0, f"descartados {rel['events_dropped_non_retryable']}; erros {rel['errors']}")
    if nome != "falha":
        chk("nenhuma sessao falhou", rel["sessions_err"] == 0, f"ok {rel['sessions_ok']}, erro {rel['sessions_err']}")
    if nome in ("dados-artefato", "cadencia-config"):
        estados = dict(r.split("|") for r in psql("SELECT state, count(*) FROM tarantula.jobs GROUP BY state", db).splitlines() if r)
        # dados-artefato: as coletas pedidas pela API; cadencia-config: uma ocorrencia por ativo dos AGENTs que participaram
        pedidos = res.get("coletas_pedidas", 0) if nome == "dados-artefato" else a.agents * a.assets_per_agent
        versoes = int(psql("SELECT count(*) FROM tarantula.config_versions", db))
        res["jobs_por_estado"] = estados
        chk("todo job de coleta pedido terminou 'completed'", pedidos > 0 and int(estados.get("completed", 0)) == pedidos, f"pedidos {pedidos}; estados {estados}")
        chk("uma versao de configuracao por job concluido", versoes == int(estados.get("completed", 0)), f"versoes {versoes}")
        chk("todo envio de artefato foi confirmado (3 por job)", rel["jobs_ok"] == pedidos and rel["jobs_err"] == 0, f"jobs ok {rel['jobs_ok']}, erro {rel['jobs_err']}, bytes enviados {rel['upload_bytes']}")
    refletido = int(psql("SELECT count(*) FROM tarantula.assets WHERE observed_status <> 'unknown'", db))
    esperado = a.agents * a.assets_per_agent
    if nome in ("funcional",):
        chk("todo ativo reflete o status observado", refletido == esperado, f"{refletido} de {esperado}")
    else:
        res["ativos_com_status_observado"] = f"{refletido}/{esperado}"
    return v


def imprimir(r):
    g = r["gerador"]
    say(f"\n=== {r['perfil']} | {r['agentes']} AGENTs ({r['organizacoes']} org, {r['ativos_por_agente']} ativos/AGENT) ===")
    for k, d in g["latency"].items():
        if d["n"]:
            say(f"  {k:14s} n={d['n']:>8} p50={d['p50_ms']:.1f} p95={d['p95_ms']:.1f} p99={d['p99_ms']:.1f} max={d['max_ms']:.1f} ms")
    say(f"  sessoes ok={g['sessions_ok']} erro={g['sessions_err']}; eventos {g['events_confirmed']}/{g['events_created']}; abertas (pico)={g['open_peak']}; erros={g['errors']}")
    say(f"  SERVER: {r['server']}")
    say(f"  PostgreSQL (conteiner): {r['postgres_conteiner']}; conexoes {r['postgres_conexoes']}")
    if r.get("postgres_esperas_medias"):
        say(f"  esperas do PostgreSQL (sessoes ativas por evento de espera, media das amostras): {r['postgres_esperas_medias']}")
    for f in r.get("falhas_injetadas", []):
        say(f"  falha {f['alvo']} em t={f['inicio_s']}s: janela perturbada {f['janela_perturbada_s']}s; {f['sessoes_com_erro_na_janela']} sessoes com erro; {f['segundos_sem_sessao_ok']} s sem sessao OK")
    for e in r.get("eventos_do_server", []):
        if e["evento"] not in ("server_iniciado", "server_pronto") or e["t"] > 0:
            say(f"  SERVER t={e['t']}s: {e['evento']}")
    if "jobs_por_estado" in r:
        say(f"  jobs por estado: {r['jobs_por_estado']}; artefatos em disco: {r['artefatos_em_disco']}")
    for c in r["verificacoes"]:
        say(f"  [{'OK' if c['ok'] else 'FALHOU'}] {c['verificacao']}: {c['detalhe']}")


# --------------------------------------------------------------------------------------------------------------
# Relatorio Markdown
# --------------------------------------------------------------------------------------------------------------
def vazao(r) -> float:
    g = r["gerador"]
    return g["events_confirmed"] / max(g["wall_secs"] - g["warmup_secs"], 1)


def cmd_report(a):
    rs = [json.loads(f.read_text(encoding="utf-8")) for f in sorted(RESULTADOS.glob("*.json"))]
    if not rs:
        raise Erro("sem resultados em " + str(RESULTADOS))
    m = rs[-1]["maquina"]
    linhas = [f"Resultados medidos ({len(rs)} execucoes). Hardware: {m['cpu']} ({m['nucleos_logicos']} threads), {m['ram_gib']} GiB; Podman VM {m['podman_vm']}.", "",
              "| perfil | AGENTs | sessoes ok/erro | eventos conf./criados | open p50/p95/p99 (ms) | evento->recibo p50/p95/p99 (ms) | SERVER CPU(%1 nucleo)/RSS MiB (max) | PG CPU/mem | verificacoes |",
              "|---|---|---|---|---|---|---|---|---|"]
    for r in rs:
        g, L = r["gerador"], r["gerador"]["latency"]
        f = lambda k: "/".join("-" if L[k][q] is None else f"{L[k][q]:.0f}" for q in ("p50_ms", "p95_ms", "p99_ms"))
        s = r["server"]
        linhas.append(f"| {r['perfil']} | {r['agentes']} | {g['sessions_ok']}/{g['sessions_err']} | {g['events_confirmed']}/{g['events_created']} | {f('open')} | {f('event_receipt')} | "
                      f"{s.get('server_cpu_pct', {}).get('max', '-')}/{s.get('server_rss_mib', {}).get('max', '-')} | "
                      f"{r['postgres_conteiner'].get('pg_cpu_pct', {}).get('max', '-')}/{r['postgres_conteiner'].get('pg_mem_mib', {}).get('max', '-')} | "
                      f"{sum(1 for v in r['verificacoes'] if v['ok'])}/{len(r['verificacoes'])} |")
    print("\n".join(linhas))


# --------------------------------------------------------------------------------------------------------------
def selftest():
    assert abs(dur_s("1h18m43.927164s") - 4723.927164) < 1e-6 and abs(dur_s("466.288ms") - 0.466288) < 1e-9 and dur_s("36.5s") == 36.5 and abs(dur_s("2m3.4s") - 123.4) < 1e-9
    assert totp("JBSWY3DPEHPK3PXP", 59) == "996554" or len(totp("JBSWY3DPEHPK3PXP", 59)) == 6
    assert resumo_amostras([{"x": 1}, {"x": 3}, {"x": 5}], "x", "y")["x"] == {"avg": 3.0, "p95": 5, "max": 5}
    rel = {"warmup_secs": 0, "timeline": [[t, 10 if not 20 <= t < 30 else 0, 3 if t == 21 else 0, 0, 0, 0] for t in range(120)]}
    r = analisar_recuperacao(rel, [{"alvo": "server", "inicio_s": 20, "fim_s": 26, "duracao_s": 6}])[0]
    assert r["sessoes_ok_por_s_antes"] == 10 and r["segundos_sem_sessao_ok"] == 10 and r["sessoes_com_erro_na_janela"] == 3 and r["janela_perturbada_s"] == 10, r
    assert pasta_frota(1000, 10, 5).name == "f1000-o10-a5" and nome_db_frota(1000, 10, 5) == PREFIXO + "f1000o10a5"
    for ruim in (["PATH=x"], ["TARANTULA_SEM_VALOR="]):
        try:
            aplicar_server_env(ruim)
            raise AssertionError(f"--server-env aceitou {ruim}")
        except Erro:
            pass
    assert validar_ip_vm("172.17.40.72", "auto") == "172.17.40.72" and validar_ip_vm("172.17.40.72", "172.17.40.72") == "172.17.40.72"
    for da_vm, digitado in (("172.17.40.72", "172.17.40.73"), ("127.0.0.1", "auto"), ("0.0.0.0", "auto"), ("8.8.8.8", "auto"), ("172.17.40.72", "0.0.0.0"), ("172.17.40.72", "abc")):
        try:
            validar_ip_vm(da_vm, digitado)
            raise AssertionError(f"IP da VM aceito indevidamente: {da_vm}/{digitado}")
        except Erro:
            pass
    st_t = {"pg": {"port": 1, "app": "a", "direto": {"host": "172.17.0.2", "port": 2}}}
    assert pg_url(st_t, APP, "d", True) == f"postgres://{APP}:a@172.17.0.2:2/d" and pg_url(st_t, APP, "d") == f"postgres://{APP}:a@{LOOP}:1/d"
    try:
        pg_url({"pg": {"port": 1, "app": "a"}}, APP, "d", True)
        raise AssertionError("--pg-direto sem `up --pg-direto-ip` deveria falhar")
    except Erro:
        pass
    SERVER_OVERRIDE["env"]["TARANTULA_SEGREDO_PLANTADO"] = "valor-secreto-plantado-9f3a"
    try:
        saida = json.dumps(servidor_no_resultado())
        assert "TARANTULA_SEGREDO_PLANTADO" in saida and "valor-secreto-plantado-9f3a" not in saida, saida  # controle: o nome entra, o valor nao
    finally:
        SERVER_OVERRIDE["env"].pop("TARANTULA_SEGREDO_PLANTADO")
    say("selftest ok")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sp = ap.add_subparsers(dest="cmd", required=True)
    sp.add_parser("build").set_defaults(f=cmd_build)
    up = sp.add_parser("up")
    up.add_argument("--pg-stat", action="store_true", help="PostgreSQL com pg_stat_statements (so na criacao do conteiner; os perfis com --pg-stat gravam as consultas mais caras)")
    up.add_argument("--pg-direto-ip", default=None, metavar="IP", help="`auto` ou o IPv4 da VM do Podman: publica TAMBEM o PostgreSQL so nesse IP (obtido e conferido por `wsl -d podman-machine-default -- ip -4 addr show eth0`; recusa se diferir), so na criacao do conteiner, para o A/B `profile --pg-direto` sem o wslrelay")
    up.set_defaults(f=cmd_up)
    d = sp.add_parser("down")
    d.add_argument("--tudo", action="store_true")
    d.set_defaults(f=cmd_down)
    fl = sp.add_parser("fleet")
    for p in (fl,):
        p.add_argument("--agents", type=int, required=True)
        p.add_argument("--orgs", type=int, default=10)
        p.add_argument("--assets-per-agent", type=int, default=5)
        p.add_argument("--per-min", type=int, default=540)
        p.add_argument("--refazer", action="store_true")
        p.add_argument("--server-env", action="append", default=None, metavar="TARANTULA_X=v", help="variavel acrescentada ao ambiente do SERVER da inscricao (ex.: TARANTULA_ENROLL_RATE_GLOBAL=6000 acelera a frota grande; repetivel)")
        p.add_argument("--retomar", action="store_true", help="inscricao ja feita: so cria ativos e agendas (restaura as credenciais do administrador)")
    fl.set_defaults(f=cmd_fleet)
    pr = sp.add_parser("profile")
    pr.add_argument("nome")
    pr.add_argument("--agents", type=int, required=True)
    pr.add_argument("--orgs", type=int, default=10)
    pr.add_argument("--assets-per-agent", type=int, default=5)
    pr.add_argument("--per-min", type=int, default=540)
    for k in ("sync-secs", "duration-secs", "drain-secs", "hold-secs", "ramp-secs", "status-interval-secs", "data-bytes", "data-every-secs", "offline-backlog", "minor", "src-ips",
              "collect-bytes", "sync-timeout-secs", "reuse-channel"):
        pr.add_argument("--" + k, type=int, default=None)
    pr.add_argument("--jobs-per-org", type=int, default=50)
    pr.add_argument("--sem-indice", action="store_true", help="remove o indice da migracao 0540 do clone descartavel antes de subir o SERVER (reproduz o estado anterior; nao altera o produto)")
    pr.add_argument("--pg-stat", action="store_true", help="grava as consultas mais caras (pg_stat_statements; exige `up --pg-stat`)")
    pr.add_argument("--pg-direto", action="store_true", help="o SERVER fala com o PostgreSQL pelo IP da VM do Podman (exige `up --pg-direto-ip`), sem o wslrelay do localhost: A/B do caminho do banco")
    pr.add_argument("--amostrar-processo", action="append", default=None, metavar="NOME.exe", help="amostra tambem a CPU deste processo do Windows (ex.: wslrelay.exe; repetivel)")
    pr.add_argument("--server-exe", default=None, help="outro binario do SERVER (A/B entre variantes compiladas)")
    pr.add_argument("--server-env", action="append", default=None, metavar="TARANTULA_X=v", help="variavel acrescentada ao ambiente do SERVER (repetivel)")
    pr.add_argument("--sufixo", default="", help="texto acrescentado ao nome do arquivo de resultado (ex.: -r1)")
    pr.add_argument("--cfg-interval-secs", type=int, default=300, help="intervalo da agenda de configuracao (minimo 60 s; o 1o slot vence em criacao + intervalo, entao 6 h = 21600 e 24 h = 86400 nao cabem numa medicao de minutos)")
    pr.add_argument("--fleet-agents", type=int, default=None, help="tamanho da frota (padrao: --agents); use para 5k/10k dentro de uma frota de 20k")
    pr.add_argument("--falhas", type=lambda s: [(int(x.split(":")[0]), x.split(":")[1]) for x in s.split(",")], default=None, help="ex.: 90:server,200:pg,310:nats")
    pr.set_defaults(f=cmd_profile)
    sp.add_parser("report").set_defaults(f=cmd_report)
    sp.add_parser("selftest").set_defaults(f=lambda a: selftest())
    a = ap.parse_args(argv)
    try:
        r = a.f(a)
        return r if isinstance(r, int) else 0
    except Erro as e:
        print(f"erro: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
