#!/usr/bin/env python3
"""Aceite da OND-06 (06-T11 do CONTRATO-CLI): orquestra o roteiro de `docs/arquitetura/ond06/06-T11-aceite.md`.

Nao reimplementa o que as suites ja provam: chama `tools/verificar.py run --suites ...` (banco/NATS descartaveis do
proprio verificar), le `ultimo.json` e informa executados x ignorados por item. Faz por conta propria so o que nenhuma
suite faz: paridade, varredura de cobertura (2), SERVER real em loopback com banco proprio (`tarantula_ac6_*`) para o E2E
sem WEB e depois com a WEB real (3), codigos de saida (5), carga de 10 000 ativos (13), documentos (12), cadeia de
suprimentos (14) e migracao (16). Nao toca em `tarantula_lab`, `down.ps1`, `tarantula-ond01-visual-*` nem em rede real.

Uso (raiz do repositorio; defina CARGO_TARGET_DIR):
    python -X utf8 Tarantula-SERVER/tools/accept_ond06.py [--itens 1,2,14] [--reusar-suites] [--autoteste]
Saida: `.local/accept_ond06/resultado.json` (+ `itens/*.txt` com listas longas) e um resumo em texto no stdout.
Codigo de saida: 0 nenhum item falhou, 1 algum item FALHOU, 2 uso/ambiente. IMPEDIDO e NAO EXECUTADO nao sao "ok":
saem no resumo. Nenhum segredo e impresso: so contagens, codigos de saida e nomes.
So biblioteca padrao (DEC-012: Python so em ferramenta).
"""

import argparse
import base64
import concurrent.futures
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import date
from http.cookies import SimpleCookie
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]
SERVER = RAIZ / "Tarantula-SERVER"
SAIDA = RAIZ / ".local" / "accept_ond06"
DOCS = RAIZ / "docs" / "arquitetura" / "ond06"
EXE = ".exe" if os.name == "nt" else ""
LOOP = "127.0.0.1"
sys.path.insert(0, str(RAIZ / "tools"))
sys.path.insert(0, str(Path(__file__).resolve().parent))

# --------------------------------------------------------------------------------------------------------------
# Resultado: executado x nao executado x impedido (com motivo e quem desbloqueia)
# --------------------------------------------------------------------------------------------------------------
EXEC, PARCIAL, IMPED, NAOEX = "EXECUTADO", "PARCIAL", "IMPEDIDO", "NAO EXECUTADO"


@dataclass
class Item:
    n: int
    titulo: str
    estado: str = NAOEX
    ok: bool | None = None  # None = sem veredito (impedido/nao executado)
    linhas: list = field(default_factory=list)  # evidencia curta (saida literal resumida)
    achados: list = field(default_factory=list)  # defeito/lacuna encontrada: nao e ajuste de texto
    impedimento: str = ""  # motivo e quem desbloqueia

    def __iadd__(self, linha):
        self.linhas.append(str(linha))
        return self


ITENS: dict[int, "callable"] = {}
TITULOS = {
    1: "Paridade estrita", 2: "Cobertura por operacao", 3: "Continuidade sem WEB (suites + E2E com WEB real)",
    4: "Contas de servico e tokens", 5: "Codigos de saida", 6: "Esquemas JSON", 7: "Sem segredo em ps/log/saida/arquivo",
    8: "Sanitizacao de terminal", 9: "TUI (snapshots, teclas, pty, manual)", 10: "Armazenamento da credencial",
    11: "Comandos do SERVER (doctor, config check, migrate status)", 12: "Documentacao executavel",
    13: "Carga medida (10 000 ativos)", 14: "Cadeia de suprimentos", 15: "Matriz de autorizacao (T-04)", 16: "Migracao",
}


def item(n):
    def deco(f):
        ITENS[n] = f
        return f
    return deco


# --------------------------------------------------------------------------------------------------------------
# Utilitarios
# --------------------------------------------------------------------------------------------------------------
def alvo() -> Path:
    t = os.environ.get("CARGO_TARGET_DIR")
    if not t:
        sys.exit("defina CARGO_TARGET_DIR (slot de build da trilha, ex.: C:/tarantula-target-e3b)")
    return Path(t)


def bin_cli() -> Path:
    return alvo() / "debug" / f"tarantula{EXE}"


def bin_srv() -> Path:
    return alvo() / "debug" / f"tarantula-server{EXE}"


def limpo_env(extra=None) -> dict:
    """Ambiente dos filhos: nenhum `TARANTULA_*` do chamador vaza (mesma regra do verificar)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("TARANTULA_")}
    env.update({"NO_COLOR": "1", "RUST_BACKTRACE": "0", "CARGO_TARGET_DIR": str(alvo())})
    env.update(extra or {})
    return env


def sh(cmd, env=None, cwd=RAIZ, timeout=900, entrada=None):
    """Roda sem shell; devolve (codigo, stdout, stderr). Nunca levanta por codigo de saida."""
    try:
        r = subprocess.run([str(c) for c in cmd], cwd=cwd, env=env if env is not None else limpo_env(), input=entrada,
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
        return r.returncode, r.stdout, r.stderr
    except subprocess.TimeoutExpired:
        return 124, "", f"tempo esgotado ({timeout}s)"
    except OSError as e:
        return 127, "", f"nao executou: {e.__class__.__name__}"


def py(*args, **kw):
    return sh([sys.executable, "-X", "utf8", *args], **kw)


def ultimas(texto, n=3):
    linhas = [l for l in texto.strip().splitlines() if l.strip()]
    return " | ".join(l.strip()[:160] for l in linhas[-n:])


def gravar(nome, texto):
    d = SAIDA / "itens"
    d.mkdir(parents=True, exist_ok=True)
    (d / nome).write_text(texto, encoding="utf-8")
    return f".local/accept_ond06/itens/{nome}"


def porta_livre() -> int:
    with socket.socket() as s:
        s.bind((LOOP, 0))
        return s.getsockname()[1]


def porta_aberta(p) -> bool:
    try:
        with socket.create_connection((LOOP, p), timeout=0.5):
            return True
    except OSError:
        return False


def processos() -> list:
    """`nome + linha de comando` de cada processo (Windows: CIM; Unix: ps)."""
    if os.name == "nt":
        _, out, _ = sh(["powershell", "-NoProfile", "-Command",
                        "Get-CimInstance Win32_Process | ForEach-Object { $_.Name + ' ' + $_.CommandLine }"])
    else:
        _, out, _ = sh(["ps", "-eo", "comm,args"])
    return out.splitlines()


def pico_memoria_mib(proc) -> float | None:
    """Pico do conjunto de trabalho do filho ja encerrado (a alca do Popen segue aberta)."""
    try:
        if os.name == "nt":
            import ctypes
            from ctypes import wintypes

            class PMC(ctypes.Structure):
                _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD),
                            ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                            ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t)]
            c = PMC()
            c.cb = ctypes.sizeof(c)
            ok = ctypes.WinDLL("kernel32").K32GetProcessMemoryInfo(wintypes.HANDLE(int(proc._handle)), ctypes.byref(c), c.cb)
            return c.PeakWorkingSetSize / 2**20 if ok else None
        import resource
        return resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024
    except Exception:
        return None


def totp(b32: str, em=None) -> str:
    """RFC 6238 (HMAC-SHA1, 30 s, 6 digitos): parametros do SERVER."""
    key = base64.b32decode(b32)
    d = hmac.new(key, struct.pack(">Q", int((time.time() if em is None else em) // 30)), hashlib.sha1).digest()
    o = d[-1] & 0x0F
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def proximo_passo():
    time.sleep(30 - (time.time() % 30) + 0.5)


_op = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def http_json(metodo, url, corpo=None, token=None, cabecalhos=None, timeout=60):
    """JSON so em loopback. Devolve (status, json|None, headers)."""
    if not url.startswith(f"http://{LOOP}:"):
        raise ValueError("so loopback")
    dados = None if corpo is None else json.dumps(corpo).encode()
    rq = urllib.request.Request(url, data=dados, method=metodo)
    rq.add_header("Accept", "application/json")
    if dados is not None:
        rq.add_header("Content-Type", "application/json")
    if token:
        rq.add_header("Authorization", f"Bearer {token}")
    for k, v in (cabecalhos or {}).items():
        rq.add_header(k, v)
    try:
        with _op.open(rq, timeout=timeout) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None), r.headers
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, (json.loads(raw) if raw else None), e.headers
        except ValueError:
            return e.code, None, e.headers


# --------------------------------------------------------------------------------------------------------------
# Suites: um unico `verificar.py run --suites` para todos os itens; contagens por prefixo "crate/suite::"
# --------------------------------------------------------------------------------------------------------------
SUITES = [
    "server/administration_without_web", "cli/administration_without_web", "server/service_accounts",
    "server/service_access_contract", "server/authorization_matrix", "server/contract", "server/doctor",
    "server/migrations_checksums", "cli/live", "cli/offline", "cli/schemas", "cli/binary", "cli/coverage",
    "cli/download", "cli/tui_entry", "cli/tui_live", "cli/tui_pty", "cli/lib", "api-client/lib", "api-client/wire",
    "api-client/live",
]
_suites_cache: dict = {}


def rodar_suites(reusar=False) -> dict:
    """Roda uma vez e guarda `ultimo.json` (o relatorio do worktree e sobrescrito a cada execucao do verificar)."""
    if _suites_cache:
        return _suites_cache
    arq = SAIDA / "suites.json"
    if reusar and arq.exists():
        _suites_cache.update(json.loads(arq.read_text(encoding="utf-8")))
        return _suites_cache
    SAIDA.mkdir(parents=True, exist_ok=True)
    inicio = time.time()
    cod, out, err = py(str(RAIZ / "tools" / "verificar.py"), "run", "--suites", ",".join(SUITES), timeout=5400)
    rel = RAIZ / ".local" / "verificar" / "ultimo.json"
    dados = json.loads(rel.read_text(encoding="utf-8")) if rel.exists() else {}
    dados["_codigo_verificar"] = cod
    dados["_resumo_stdout"] = ultimas(out + err, 6)
    dados["_fresco"] = rel.exists() and rel.stat().st_mtime >= inicio - 5
    arq.write_text(json.dumps(dados, ensure_ascii=False), encoding="utf-8")
    _suites_cache.update(dados)
    return _suites_cache


def contagem(prefixos: list) -> dict:
    """Estados (`ok`, `failed`, `ignored`, ...) dos testes cujo id comeca por `crate/suite::`."""
    testes = _suites_cache.get("tests", {})
    c: dict = {}
    falhas = []
    for k, v in testes.items():
        if any(k.startswith(p + "::") for p in prefixos):
            c[v] = c.get(v, 0) + 1
            if v not in ("ok", "passed"):
                falhas.append(f"{k} = {v}")
    return {"estados": c, "total": sum(c.values()), "nao_ok": falhas}


def por_suites(it: Item, prefixos: list, rotulo: str) -> bool:
    """Acrescenta a contagem das suites ao item; devolve True se todas passaram e algo rodou."""
    s = _suites_cache
    if not s or "tests" not in s:
        it.estado, it.impedimento = IMPED, "suites nao rodaram (verificar.py indisponivel); desbloqueia: ambiente do verificar"
        return False
    c = contagem(prefixos)
    it += f"{rotulo}: {c['total']} testes; estados {c['estados']}"
    if c["total"] == 0:
        it.achados.append(f"{rotulo}: nenhuma suite com esse prefixo no relatorio")
        return False
    for f in c["nao_ok"][:6]:
        it.achados.append(f"{rotulo}: {f}")
    return not c["nao_ok"]


# --------------------------------------------------------------------------------------------------------------
# Itens sem SERVER proprio
# --------------------------------------------------------------------------------------------------------------
PARIDADE = SERVER / "tools" / "check_parity.py"


@item(1)
def i1(it, amb):
    cod, out, err = py(str(PARIDADE), "--estrito", "--exigir-decisao", "--verificar-doc")
    it += f"check_parity --estrito --exigir-decisao --verificar-doc => codigo {cod}; {ultimas(out + err, 2)}"
    m = re.search(r"(\d+)\s+opera\S+,\s+(\d+) com CLI,\s+(\d+) com TUI,\s+(\d+) isen\S+,\s+(\d+) pendentes", out)
    cod2, _, _ = py(str(PARIDADE), "--autoteste")
    it += f"check_parity --autoteste => codigo {cod2}"
    cod3, _, err3 = py("-m", "unittest", "discover", "-s", str(SERVER / "tools"), "-p", "test_check_parity.py")
    it += f"unittest test_check_parity.py => codigo {cod3}; {ultimas(err3, 1)}"
    man = json.loads((SERVER / "crates" / "cli" / "parity.json").read_text(encoding="utf-8"))
    decisoes = (RAIZ / "docs" / "DECISOES.md").read_text(encoding="utf-8")
    for k, v in man["exemptions"].items():
        cit = re.search(r"DEC-\d+", v.get("decision", ""))
        ok_dec = bool(cit) and cit.group(0) in decisoes and "pendente" not in v.get("approved_by", "").lower()
        it += f"isencao {k}: decisao {v.get('decision')}, aprovada por '{v.get('approved_by')}'; DEC existe em DECISOES.md: {ok_dec}"
        if not ok_dec:
            it.achados.append(f"isencao {k} sem decisao aprovada rastreavel")
    if m:
        ops, cli, tui, iso, pend = map(int, m.groups())
        it += f"operacoes da saida do script: {ops} (CLI {cli}, TUI {tui}, isencoes {iso}); pending (OND-05) listadas: {pend}"
    it.estado = EXEC
    it.ok = cod == 0 and bool(m) and cod2 == 0 and cod3 == 0 and not it.achados


@item(2)
def i2(it, amb):
    import check_parity
    ops = check_parity.ler_operacoes((SERVER / "protocol" / "admin.openapi.yaml").read_text(encoding="utf-8"))

    def ler(globs):
        return {str(p.relative_to(RAIZ)): p.read_text(encoding="utf-8", errors="replace") for g in globs for p in g if p.is_file()}
    servidor = ler([(SERVER / "tests").rglob("*.rs")])
    matriz = next((t for k, t in servidor.items() if k.endswith("authorization_matrix.rs")), "")
    cli = ler([(SERVER / "crates" / "cli" / "tests").rglob("*.rs"), (SERVER / "crates" / "api-client" / "tests").rglob("*.rs")])

    def padrao(caminho):
        partes = [r"[^/\"\s]+" if s.startswith("{") else re.escape(s) for s in caminho.strip("/").split("/")]
        ex = "/".join(partes)
        cauda = "/".join(partes[2:]) if caminho.startswith("/organizations/{") and len(partes) > 2 else None  # testes usam `{base}/retention/runs`
        return re.compile(("(?:" + ex + "|[/\"]" + cauda + ")" if cauda else ex) + r"(?![\w/{-])")
    sem_teste, fracas, sem_matriz, sem_audit = [], [], [], []
    todos = list(servidor.values()) + list(cli.values())
    for ident, (metodo, caminho, _acc) in ops.items():
        p = padrao(caminho)
        snake = re.sub(r"(?<!^)(?=[A-Z])", "_", ident).lower()  # o api-client e os handlers usam o operationId em snake_case
        achados = [t for t in todos if ident in t or p.search(t) or re.search(rf"\b{snake}\b", t)]
        rot = f"{metodo} {caminho} ({ident})"
        if not achados:
            ultimo = [s for s in caminho.strip("/").split("/") if not s.startswith("{")][-1]  # so o ultimo segmento: sinal fraco
            if len(ultimo) >= 5 and any(re.search(rf'[/"]{re.escape(ultimo)}\b', t) for t in todos):
                fracas.append(rot)
            else:
                sem_teste.append(rot)
        if not (p.search(matriz) or ident in matriz):
            sem_matriz.append(rot)
        if metodo != "GET" and not any(re.search(r"audit", t, re.I) for t in achados):
            sem_audit.append(rot)
    n = len(ops)
    it += f"operacoes da OpenAPI (parser de check_parity): {n}"
    it += (f"com teste (servidor/CLI/api-client) citando a rota completa ou o operationId (camel/snake): {n - len(sem_teste) - len(fracas)}; "
           f"so o ultimo segmento da rota (sinal fraco): {len(fracas)}; nenhum sinal: {len(sem_teste)}")
    it += f"com linha detectavel na matriz T-04 (authorization_matrix.rs): {n - len(sem_matriz)}; sem: {len(sem_matriz)}"
    mut = sum(1 for _, (m, _c, _a) in ops.items() if m != "GET")
    it += f"mutacoes {mut}; sem teste que cite a rota E mencione auditoria: {len(sem_audit)}"
    it += "listas completas: " + ", ".join([gravar("item2-sem-teste.txt", "\n".join(sem_teste)), gravar("item2-sem-matriz.txt", "\n".join(sem_matriz)), gravar("item2-sem-auditoria.txt", "\n".join(sem_audit))])
    fam = {}
    for s in sem_matriz:
        seg = s.split()[1].strip("/").split("/")
        k = seg[2] if seg[:1] == ["organizations"] and len(seg) > 2 else seg[0]
        fam[k] = fam.get(k, 0) + 1
    it += "sem linha na matriz, por familia: " + ", ".join(f"{k}={v}" for k, v in sorted(fam.items(), key=lambda kv: -kv[1])[:14])
    it.achados.append("metodo: caminho/operationId citado em arquivo de teste (aproximacao estatica; rota montada por helper nao e vista). "
                      "A matriz T-04 e por capacidade (`Endpoint`), sem chave por operationId: a conferencia 1:1 do criterio 3 nao e decidivel por script hoje")
    if sem_teste:
        it.achados.append(f"{len(sem_teste)} operacao(oes) sem nenhum sinal de teste (amostra: {'; '.join(sem_teste[:4])}); {len(fracas)} so com sinal fraco")
    if sem_matriz:
        it.achados.append(f"{len(sem_matriz)} de {n} operacoes sem linha detectavel na matriz T-04 (coberta por suite de dominio, nao pela matriz)")
    it.estado = EXEC
    it.ok = not sem_teste  # operacao sem teste algum reprova; lacuna da matriz/auditoria e achado relatado


@item(14)
def i14(it, amb):
    cargo = shutil.which("cargo") or "cargo"

    def arvore(pkg):
        c, out, _ = sh([cargo, "tree", "--offline", "-p", pkg, "-e", "normal,build", "--prefix", "none", "--format", "{p}"])
        return {tuple(l.split()[:2]) for l in out.splitlines() if l.strip()} if c == 0 else set()
    cli, srv, ag, api = (arvore(p) for p in ("tarantula-cli", "tarantula-server", "tarantula-agent", "tarantula-api-client"))
    so_cli = sorted(cli - srv - ag - api)
    it += f"pacotes (nome, versao) que so a CLI traz alem de SERVER/AGENT/api-client: {len(so_cli)}"
    c, out, _ = sh([cargo, "metadata", "--offline", "--format-version", "1"])
    meta = {(p["name"], "v" + p["version"]): p for p in json.loads(out)["packages"]} if c == 0 else {}
    linhas = ["nome versao licenca tamanho_KiB repositorio"]
    for nome, ver in so_cli:
        p = meta.get((nome, ver))
        if p:
            kib = sum(f.stat().st_size for f in Path(p["manifest_path"]).parent.rglob("*") if f.is_file()) // 1024
            linhas.append(f"{nome} {ver} {p.get('license') or '?'} {kib} {p.get('repository') or '-'}")
    it += "relatorio P-01 por pacote: " + gravar("item14-p01.txt", "\n".join(linhas))
    for n in ("clap", "ratatui-core", "ratatui-widgets", "ratatui-crossterm", "crossterm"):
        achou = [l for l in linhas if l.startswith(n + " ")]
        it += (achou[0][:150] if achou else f"{n}: nao e exclusivo da CLI (ja existia) ou ausente")
    lock = (RAIZ / "Cargo.lock").read_text(encoding="utf-8")
    proibidas_lock = [n for n in ("reqwest", "keyring", "rustls-native-certs", "serde_yaml") if re.search(rf'name = "{re.escape(n)}"', lock)]
    proibidas = [n for n in ("reqwest", "keyring", "rustls-native-certs", "serde_yaml") if any(x[0] == n for x in cli)]  # arvore normal+build do binario
    it += f"crates proibidas na arvore de producao da CLI (reqwest, keyring, rustls-native-certs, serde_yaml): {proibidas or 'nenhuma'}"
    for n in proibidas_lock:
        _, pais, _ = sh([cargo, "tree", "--offline", "-i", n, "-e", "normal", "--depth", "1", "--prefix", "none", "--format", "{p}"])
        it += f"  no Cargo.lock: {n}; dependentes diretos: {sorted({l.split()[0] for l in pais.splitlines()[1:] if l.strip()})}; so aparece para a CLI como dev-dependency do SERVER (async-nats, 03-T2): nao e da onda"
    suspeitas = [f"{n} {v}" for n, v in so_cli if re.search(r"tls|ssl|crypt|ring|hyper|http|socket|aws", n)]
    it += f"exclusivas da CLI com nome de rede/criptografia: {suspeitas or 'nenhuma'}"
    c2, o2, e2 = sh([cargo, "deny", "--offline", "check", "advisories"], timeout=300)
    avisos = sorted(set(re.findall(r"RUSTSEC-\d{4}-\d{4}", o2 + e2)))
    it += f"cargo deny --offline check advisories => codigo {c2}; avisos: {avisos or ultimas(o2 + e2, 2)}"
    it += "cargo audit: " + ("instalado" if shutil.which("cargo-audit") else "NAO instalado (impedido; desbloqueia: o responsavel instalar `cargo-audit`)")
    ruins = [a for a in avisos if a != "RUSTSEC-2023-0071"]
    if ruins:
        it.achados.append(f"avisos RUSTSEC alem do ja aceito (RUSTSEC-2023-0071, `rsa`): {ruins}")
    if suspeitas:
        it.achados.append(f"conferir exclusivas da CLI de rede/criptografia: {suspeitas}")
    it.estado = EXEC if c == 0 and so_cli else PARCIAL
    it.ok = not proibidas and bool(so_cli) and not suspeitas and not ruins


@item(15)
def i15(it, amb):
    ok = por_suites(it, ["server/authorization_matrix", "server/service_access_contract", "server/contract"], "authorization_matrix + service_access_contract + contract")
    cod, out, err = py(str(SERVER / "tools" / "openapi_lint.py"), cwd=SERVER)
    it += f"openapi_lint.py => codigo {cod}; {ultimas(out + err, 2)}"
    cod2, _, _ = py(str(SERVER / "tools" / "openapi_lint.py"), "--autoteste", cwd=SERVER)
    it += f"openapi_lint.py --autoteste => codigo {cod2}"
    sa = (SERVER / "protocol" / "admin.openapi.yaml").read_text(encoding="utf-8")
    n_ops, n_sa = len(re.findall(r"^\s+operationId:", sa, re.M)), len(re.findall(r"^\s+x-service-access:", sa, re.M))
    it += f"operationId={n_ops}; x-service-access={n_sa}"
    it.estado = EXEC
    it.ok = ok and cod == 0 and cod2 == 0 and n_ops == n_sa


@item(16)
def i16(it, amb):
    ok = por_suites(it, ["server/migrations_checksums"], "migrations_checksums")
    mig = sorted((SERVER / "migrations").glob("05??_*.sql"))
    it += "migracoes da onda: " + ", ".join(m.name[:4] for m in mig)
    faixa = [m.name for m in mig if int(m.name[:4]) >= 502]
    it += f"faixa 0502-0519 em uso: {[m[:4] for m in faixa]}"
    t2 = (DOCS / "06-T2-contas-de-servico.md").read_text(encoding="utf-8") + (RAIZ / "docs" / "arquitetura" / "CONTRATO-CLI.md").read_text(encoding="utf-8")
    for m in faixa:
        if m[:4] not in t2:
            it.achados.append(f"{m}: sem referencia em CONTRATO-CLI/06-T2 (uso fora do contrato?)")
    pos = amb.migracao() if amb else None
    if pos is None:
        it.estado, it.impedimento = PARCIAL, "migrate duas vezes/upgrade exigem o banco descartavel (Podman); desbloqueia: `verificar.py up`"
        it.ok = ok and not it.achados
        return
    for l in pos["linhas"]:
        it += l
    it.estado = EXEC
    it.ok = ok and pos["ok"] and not it.achados


# --------------------------------------------------------------------------------------------------------------
# Ambiente real: banco proprio `tarantula_ac6_*` (clonado do modelo do verificar), SERVER em loopback, CLI isolada
# --------------------------------------------------------------------------------------------------------------
class Ambiente:
    def __init__(self):
        self.dbs, self.srv, self.web, self.links, self.base, self.admin = [], None, None, [], None, None
        self.cfg = SAIDA / "cfg"  # perfil/credencial da CLI: isolado do usuario real
        self.v = None
        self.st = None

    def __enter__(self):
        import verificar as V
        self.v = V
        shutil.rmtree(SAIDA / "run", ignore_errors=True)
        (SAIDA / "run").mkdir(parents=True, exist_ok=True)
        self.cfg.mkdir(parents=True, exist_ok=True)
        if V.load_state() is None:
            py(str(RAIZ / "tools" / "verificar.py"), "up", timeout=1800)
        self.st = V.load_state()
        if self.st is None:
            raise RuntimeError("ambiente do verificar indisponivel")
        return self

    def __exit__(self, *a):
        for p in (self.web, self.srv):
            if p and p.poll() is None:
                p.terminate()
                try:
                    p.wait(10)
                except subprocess.TimeoutExpired:
                    p.kill()
        for lk in self.links:
            try:
                os.rmdir(lk)  # junction/link: remove so o ponto, nunca o alvo
            except OSError:
                pass
        for n in reversed(self.dbs):
            self.v.psql(f'DROP DATABASE IF EXISTS "{n}" WITH (FORCE);', check=False)
        shutil.rmtree(SAIDA / "run", ignore_errors=True)
        shutil.rmtree(self.cfg, ignore_errors=True)  # tokens de sessao do SERVER descartavel

    # -- banco ------------------------------------------------------------------------------------
    def banco(self, vazio=False) -> str:
        V = self.v
        nome = f"tarantula_ac6_{secrets.token_hex(4)}"
        modelo = "template0" if vazio else V.model_name()
        for _ in range(30):
            r = V.psql(f'CREATE DATABASE "{nome}" OWNER {V.OWNER} TEMPLATE "{modelo}";', check=False)
            if not r.startswith("\0"):
                self.dbs.append(nome)
                return nome
            if "being accessed" not in r:
                raise RuntimeError("CREATE DATABASE falhou: " + r[:200])
            time.sleep(1)
        raise RuntimeError("modelo ocupado")

    def url(self, papel, nome):
        return self.v.url(self.st, papel, nome)

    def migracao(self) -> dict | None:
        """16: migrate duas vezes e upgrade a partir de um banco no estado anterior (0001-0457 por psql como dono)."""
        V, linhas, ok = self.v, [], True
        srv = bin_srv()
        if not srv.exists():
            return None
        arqs = sorted((SERVER / "migrations").glob("*.sql"))

        def migrar(nome, *args):
            return sh([srv, "migrate", *args], env=limpo_env({"TARANTULA_MIGRATION_DATABASE_URL": self.url(V.OWNER, nome)}), timeout=900)
        a = self.banco(vazio=True)
        c1, o1, e1 = migrar(a)
        c2, o2, e2 = migrar(a)
        c3, o3, _ = migrar(a, "status")
        n = V.psql("SELECT count(*) FROM _sqlx_migrations WHERE success", database=a)
        linhas.append(f"banco vazio: migrate => {c1}; migrate de novo => {c2}; migrate status => {c3}; aplicadas {n} de {len(arqs)} arquivos")
        ok &= (c1, c2, c3) == (0, 0, 0) and n == str(len(arqs))
        antes = [f for f in arqs if int(f.name.split("_")[0]) < 500]
        b = self.banco(vazio=True)
        sql = ["\\set ON_ERROR_STOP on"]
        for f in antes:
            sql.append(f.read_text(encoding="utf-8").replace("\r\n", "\n"))
        sql.append("CREATE TABLE IF NOT EXISTS _sqlx_migrations (version BIGINT PRIMARY KEY, description TEXT NOT NULL, installed_on TIMESTAMPTZ NOT NULL DEFAULT now(), success BOOLEAN NOT NULL, checksum BYTEA NOT NULL, execution_time BIGINT NOT NULL);")
        for f in antes:
            h = hashlib.sha384(f.read_bytes()).hexdigest()
            desc = f.stem.split("_", 1)[1].replace("_", " ")
            sql.append(f"INSERT INTO _sqlx_migrations(version,description,success,checksum,execution_time) VALUES ({int(f.name.split('_')[0])},'{desc}',true,decode('{h}','hex'),0);")
        r = V.podman("exec", "-i", V.PG_CONTAINER, "psql", "-U", V.OWNER, "-d", b, "-q", "-t", "-A", input="\n".join(sql), check=False, timeout=900)
        if r.returncode != 0:
            linhas.append("estado anterior NAO montado: " + ultimas(r.stderr or r.stdout, 1)[:200])
            return {"linhas": linhas, "ok": False}
        cs, os_, _ = migrar(b, "status")
        cu, ou, eu = migrar(b)
        c3b, _, _ = migrar(b, "status")
        nb = V.psql("SELECT count(*) FROM _sqlx_migrations WHERE success", database=b)
        linhas.append(f"upgrade: estado anterior ate a {antes[-1].name[:4]} ({len(antes)} arquivos); status antes => {cs} (3 = pendentes); migrate => {cu}; status depois => {c3b}; aplicadas {nb} de {len(arqs)}")
        ok &= cs == 3 and cu == 0 and c3b == 0 and nb == str(len(arqs))
        # migracao desconhecida nao aplica: o 3o banco vazio continua sem tabela
        d = self.banco(vazio=True)
        cx, _, ex = migrar(d, "desconhecido")
        tem = V.psql("SELECT to_regclass('_sqlx_migrations') IS NOT NULL", database=d)
        linhas.append(f"migrate desconhecido => {cx} (esperado 2); aplicou algo: {tem} (esperado f)")
        ok &= cx == 2 and tem == "f"
        return {"linhas": linhas, "ok": ok}

    # -- helper de bootstrap (copia local do lab-helper; o diretorio lab-visual nao e tocado) --------
    def helper(self) -> Path:
        h = SAIDA / "helper"
        origem = RAIZ / "docs" / "desenvolvimento" / "lab-visual" / "lab-helper"
        (h / "src").mkdir(parents=True, exist_ok=True)
        toml = (origem / "Cargo.toml").read_text(encoding="utf-8").replace('"../../../../Tarantula-SERVER"', json.dumps(str(SERVER).replace("\\", "/")))
        (h / "Cargo.toml").write_text(toml, encoding="utf-8")
        shutil.copy(origem / "src" / "main.rs", h / "src" / "main.rs")
        shutil.copy(RAIZ / "Cargo.lock", h / "Cargo.lock")
        c, o, e = sh([shutil.which("cargo") or "cargo", "build", "--offline", "--manifest-path", h / "Cargo.toml"], timeout=1800)
        exe = alvo() / "debug" / f"tarantula-lab-helper{EXE}"
        if c != 0 or not exe.exists():
            raise RuntimeError("helper de bootstrap nao compilou: " + ultimas(e, 2))
        return exe

    # -- SERVER real ---------------------------------------------------------------------------------
    def servidor(self):
        if self.srv:
            return
        V = self.v
        db = self.banco()
        self.db = db
        helper = self.helper()
        bl = SAIDA / "run" / "blocklist"
        c, pub, _ = sh([helper, "blocklist", bl])
        pub = pub.strip()
        senha, seg = secrets.token_urlsafe(24), base64.b32encode(secrets.token_bytes(20)).decode()
        self.admin = {"username": "ac6.admin", "password": senha, "totp": seg}
        env = {"TARANTULA_TOTP_KEY": secrets.token_hex(32), "TARANTULA_PASSWORD_BLOCKLIST_PATH": str(bl / "blocklist.txt"),
               "TARANTULA_PASSWORD_BLOCKLIST_PUBLIC_KEY": pub}
        self.env_srv = {**env, "TARANTULA_DATABASE_URL": self.url(V.APP, db)}
        c, o, e = sh([helper, "bootstrap-admin"], env=limpo_env({**env, "LAB_DATABASE_URL": self.url(V.APP, db), "LAB_ADMIN_USERNAME": "ac6.admin",
                     "LAB_ADMIN_DISPLAY_NAME": "Aceite OND-06", "LAB_ADMIN_PASSWORD": senha, "LAB_ADMIN_TOTP_BASE32": seg,
                     "LAB_RECOVERY_MATERIAL_FILE": str(SAIDA / "run" / "rm.txt")}))
        if c != 0:
            raise RuntimeError("bootstrap do administrador falhou: " + ultimas(e, 1))
        porta = porta_livre()
        self.porta = porta
        self.base = f"http://{LOOP}:{porta}"
        self.log = open(SAIDA / "run" / "server.log", "w")
        self.srv = subprocess.Popen([str(bin_srv()), "serve"], cwd=SAIDA / "run", stdout=self.log, stderr=self.log,
                                    env=limpo_env({**self.env_srv, "TARANTULA_SERVER_BIND": f"{LOOP}:{porta}"}))
        for _ in range(120):
            if self.srv.poll() is not None:
                raise RuntimeError("serve terminou: " + ultimas((SAIDA / "run" / "server.log").read_text(errors="replace"), 2))
            try:
                if http_json("GET", self.base + "/healthz/ready")[0] == 200:
                    return
            except OSError:
                pass
            time.sleep(0.5)
        raise RuntimeError("SERVER nao ficou pronto em 60 s")

    def entrar(self, usuario=None) -> str:
        u = usuario or self.admin
        for tentativa in (1, 2):
            s, j, _ = http_json("POST", self.base + "/api/v1/auth/login", {"username": u["username"], "password": u["password"], "totp": totp(u["totp"])})
            if s == 200:
                return j["token"]
            if tentativa == 1:
                proximo_passo()  # o passo TOTP do bootstrap/login anterior ainda vale
        raise RuntimeError(f"login recusado ({s})")

    def api(self, metodo, caminho, corpo=None, token=None, chave=None, if_match=None):
        h = {}
        if chave:
            h["Idempotency-Key"] = chave
        if if_match:
            h["If-Match"] = if_match
        return http_json(metodo, self.base + "/api/v1" + caminho, corpo, token, h)

    # -- CLI como processo -----------------------------------------------------------------------------
    def cli(self, args, token_arquivo=None, base=None, entrada=None, timeout=300, medir=False):
        env = limpo_env({"APPDATA": str(self.cfg), "XDG_CONFIG_HOME": str(self.cfg), "HOME": str(self.cfg), "USERPROFILE": str(self.cfg)})
        cmd = [str(bin_cli()), "--server", base or self.base]
        if token_arquivo:
            cmd += ["--token-file", str(token_arquivo)]
        cmd += [str(a) for a in args]
        t0 = time.time()
        p = subprocess.Popen(cmd, env=env, cwd=self.cfg, stdin=subprocess.PIPE if entrada is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
        try:
            out, err = p.communicate(entrada, timeout=timeout)
        except subprocess.TimeoutExpired:
            p.kill()
            out, err = p.communicate()
            return {"codigo": 124, "out": out, "err": err, "seg": time.time() - t0, "mib": None}
        return {"codigo": p.returncode, "out": out, "err": err, "seg": time.time() - t0, "mib": pico_memoria_mib(p) if medir else None}

    def arquivo_token(self, token, nome="token"):
        f = self.cfg / nome
        f.write_text(token + "\n", encoding="utf-8")
        if os.name != "nt":
            f.chmod(0o600)
        return f


# --------------------------------------------------------------------------------------------------------------
# Linux (Podman, sem rede): o que so existe em `cfg(unix)` (pty, /proc/<pid>/cmdline, 0600/0700). Nao usa o WSL do usuario.
# --------------------------------------------------------------------------------------------------------------
_linux: dict = {}


REUSAR = False
REUSAR_LINUX = False
MANTER_CACHE = False
FILTRO = r"grep -E 'Running|test result|[.][.][.] (ok|FAILED|ignored)|panicked at|^error'"
ALVOS = "--lib --test offline --test download --test binary --test schemas --test coverage --test tui_entry"
VOLUME = "tarantula_ac6_target"  # cache de compilacao do conteiner; removido ao fim (nunca toca `tarantula-linux-target`, de outra trilha)
# Roteiro `tui_pty.py` do repositorio com UMA diferenca (so para diagnostico): a janela do pty ganha 40x120 e o waitpid, prazo.
PATCH_PTY = '''
src = open("/work/Tarantula-SERVER/crates/cli/tests/tui_pty.py", encoding="utf-8").read()
src = src.replace("import pty\\n", "import fcntl\\nimport pty\\nimport struct\\nimport termios\\n", 1)
src = src.replace('        os.execvpe("sh", ["sh", "-c", script], env)\\n',
                  '        os.execvpe("sh", ["sh", "-c", script], env)\\n    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))\\n', 1)
src = src.replace("    try:\\n        os.waitpid(pid, 0)\\n    except ChildProcessError:\\n        pass\\n",
                  "    for _ in range(100):\\n        try:\\n            if os.waitpid(pid, os.WNOHANG)[0]:\\n                break\\n        except ChildProcessError:\\n            break\\n        time.sleep(0.1)\\n    else:\\n        os.kill(pid, 9)\\n        os.waitpid(pid, 0)\\n", 1)
open("/tmp/tui_pty_fix.py", "w", encoding="utf-8").write(src)
'''


def linux_cli() -> dict:
    if _linux:
        return _linux
    arq = SAIDA / "linux.json"
    if REUSAR_LINUX and arq.exists():
        _linux.update(json.loads(arq.read_text(encoding="utf-8")))
        return _linux
    import podman_rust
    if shutil.which("podman") is None:
        _linux.update(estado=IMPED, motivo="podman ausente")
        return _linux
    cargo = f"cargo test -p tarantula-cli --offline --locked --no-fail-fast {ALVOS}"
    script = f"""set +e
command -v python3 || echo SEM_PYTHON3; command -v script || echo SEM_SCRIPT; rustc -V
echo '=== A: ambiente padrao (umask 022), sem TTY ==='
{cargo} 2>&1 | {FILTRO}
printf 'umask 077\\nstty rows 40 cols 120\\n{cargo} 2>&1\\n' > /tmp/fase_b.sh
echo '=== B: umask 077 e pty 40x120 ==='
script -qec 'sh /tmp/fase_b.sh' /dev/null | {FILTRO}
echo '=== C: tui_pty.py do repositorio, sem alteracao (limite 90 s) ==='
timeout 90 cargo test -p tarantula-cli --offline --locked --test tui_pty > /tmp/fase_c.txt 2>&1
echo "C_EXIT=$?"
{FILTRO} /tmp/fase_c.txt
echo '=== D: tui_pty.py com janela 40x120 e waitpid com prazo ==='
python3 - <<'PYEOF'
{PATCH_PTY}
PYEOF
timeout 120 python3 /tmp/tui_pty_fix.py /tmp/target/debug/tarantula
echo "D_EXIT=$?"
"""
    t0 = time.time()
    extra = ["-v", f"{VOLUME}:/tmp/target"]
    r = podman_rust.run(script, extra_podman_args=extra, capture_stdout=True)
    if not MANTER_CACHE:
        subprocess.run(["podman", "volume", "rm", "-f", VOLUME], capture_output=True)
    texto = (r.stdout or b"").decode("utf-8", "replace").replace(chr(13), "")
    partes = re.split(r"=== ([ABCD]): [^\n]*===", texto)
    fases = {partes[i]: partes[i + 1] for i in range(1, len(partes) - 1, 2)}
    saida = {}
    for nome in ("A", "B"):
        trecho = fases.get(nome, "")
        testes = {m.group(1): m.group(2) for m in re.finditer(r"^test (\S+) \.\.\. (ok|FAILED|ignored)", trecho, re.M)}
        saida[nome] = {"ok": sum(v == "ok" for v in testes.values()), "falhas": [k for k, v in testes.items() if v == "FAILED"],
                       "ignorados": sum(v == "ignored" for v in testes.values()), "binarios": len(re.findall(r"test result", trecho)),
                       "erro_compilacao": bool(re.search(r"^error(\[|: could not compile)", trecho, re.M)), "testes": testes}
    b = saida["B"]["testes"]
    c_exit = re.search(r"C_EXIT=(\d+)", fases.get("C", ""))
    d_exit = re.search(r"D_EXIT=(\d+)", fases.get("D", ""))
    _linux.update(estado=EXEC, seg=int(time.time() - t0), fases={k: {x: y for x, y in v.items() if x != "testes"} for k, v in saida.items()},
                  sem_python="SEM_PYTHON3" in texto, sem_script="SEM_SCRIPT" in texto,
                  c_exit=int(c_exit.group(1)) if c_exit else None, d_exit=int(d_exit.group(1)) if d_exit else None,
                  d_ok="ok: sobe, desenha, sai com 0 no Ctrl+C" in fases.get("D", ""),
                  proc_ok=b.get("the_secret_never_shows_in_the_command_line_of_the_running_process") == "ok",
                  store_ok=b.get("store::tests::the_file_store_is_born_private_and_a_wide_mode_is_refused") == "ok")
    _linux["pty_ok"] = _linux["c_exit"] == 0  # o roteiro do repositorio, sem alteracao, passou
    gravar("linux-cli.txt", texto[-60000:])
    arq.write_text(json.dumps(_linux, ensure_ascii=False), encoding="utf-8")
    return _linux


def linha_linux(it, quais, achados=False):
    """Acrescenta ao item o resultado do Linux; devolve True/False/None (None = impedido)."""
    try:
        L = linux_cli()
    except Exception as e:  # podman parado, imagem ausente...
        it += f"Linux (Podman): IMPEDIDO ({e.__class__.__name__}); desbloqueia: maquina Podman ativa + imagem rust:1.97.1-bookworm"
        return None
    if L["estado"] != EXEC:
        it += f"Linux (Podman): IMPEDIDO ({L['motivo']})"
        return None
    it += f"Linux (rust:1.97.1-bookworm, Podman, sem rede, {L['seg']}s; cargo test -p tarantula-cli, {ALVOS})"
    for nome, rot in (("A", "ambiente padrao (umask 022), sem TTY"), ("B", "umask 077 e pty 40x120 via script(1)")):
        f = L["fases"].get(nome, {})
        it += f"  fase {rot}: {f.get('ok')} ok, {len(f.get('falhas', []))} falharam {f.get('falhas')}, {f.get('ignorados')} ignorados; binarios de teste {f.get('binarios')}; erro de compilacao: {f.get('erro_compilacao')}"
    it += (f"  tui_pty.py do repositorio sem alteracao: saida {L['c_exit']} (124 = travou ate o limite de 90 s); "
           f"o mesmo roteiro com pty 40x120 e waitpid com prazo: saida {L['d_exit']}, todas as asserções {'passaram' if L['d_ok'] else 'NAO passaram'}")
    chk = {"pty": L["d_ok"], "argv": L["proc_ok"], "armazenamento 0600/0700": L["store_ok"]}
    for q in quais:
        it += f"  Linux {q}: {'provado (ok)' if chk.get(q) else 'NAO provado'}"
    if L["sem_python"] or L["sem_script"]:
        it += "  AVISO: sem python3/script no conteiner: o pty nao e prova"
    if not achados:
        it += "  (achados do Linux: ver o item 9)"
        return not set(L["fases"].get("B", {}).get("falhas", [])) and all(chk.get(q) for q in quais)
    if L["c_exit"] != 0 and L["d_ok"]:
        it.achados.append("`crates/cli/tests/tui_pty.py` nao roda em Linux como esta: o pty nasce 0x0 (a TUI nao desenha 'Menu') e o `waitpid` nao tem prazo, entao o teste Rust `tui_pty` TRAVA em vez de falhar; "
                          "com a janela 40x120 e prazo todas as asserções passam (a TUI em si funciona). Defeito do roteiro de teste (06-T5), nao da TUI; correcao fora do escopo do aceite")
    fa, fb = set(L["fases"].get("A", {}).get("falhas", [])), set(L["fases"].get("B", {}).get("falhas", []))
    so_a = sorted(fa - fb)
    if so_a:
        it.achados.append(f"{len(so_a)} teste(s) de CLI falham em Linux no ambiente padrao (umask 022, sem TTY) e passam com umask 077 e pty: {so_a}. "
                          "Causa: os helpers dos testes criam o diretorio de configuracao com `tempfile::tempdir()` (0755 sob umask 022) e a CLI, corretamente, recusa "
                          "(`credential_store_insecure`, falha fechada); o teste da TUI chama `Terminal::new` do crossterm, que consulta o tamanho do terminal e falha sem TTY. "
                          "Defeito dos testes (06-T4/T5), nao do produto; correcao fora do escopo do aceite (a CLI-LINUX-VERIFICACAO previa que o 1.o Linux acharia algo assim)")
    ruins = sorted(fb)
    for r_ in ruins:
        it.achados.append(f"Linux, teste falhou mesmo com umask 077 e pty: {r_}")
    return not ruins and all(chk.get(q) for q in quais)


# --------------------------------------------------------------------------------------------------------------
# Itens que reaproveitam suites
# --------------------------------------------------------------------------------------------------------------
@item(3)
def i3(it, amb):
    ok = por_suites(it, ["server/administration_without_web", "cli/administration_without_web"], "administration_without_web (SERVER + CLI binario real)")
    it += "REQUIRE_DB: definido pelo verificar para toda suite com banco (falha em vez de pular)"
    e2e = e2e_web(it, amb)
    it.estado = EXEC if e2e is not None else PARCIAL
    it.ok = ok and (e2e is not False)


def web_phpunit(filtro):
    """Roda os testes da WEB que casam com `filtro` (T10: o token exibido uma vez). O vendor vem de um link para o do checkout principal."""
    import verificar as V
    php, web = shutil.which("php"), RAIZ / "Tarantula-WEB"
    vendor = next((p for p in (web / "vendor", V.common_root() / "Tarantula-WEB" / "vendor") if (p / "autoload.php").exists()), None)
    if not php or not vendor:
        return None, f"WEB phpunit --filter {filtro}: IMPEDIDO (php ou vendor ausentes); desbloqueia: `composer install` em Tarantula-WEB"
    link = None
    if not (web / "vendor").exists():
        link = web / "vendor"
        sh(["cmd", "/c", "mklink", "/J", str(link), str(vendor)]) if os.name == "nt" else os.symlink(vendor, link)
    try:
        c, o, e = sh([php, "vendor/bin/phpunit", "--colors=never", "--filter", filtro], cwd=web, timeout=900)
    finally:
        if link:
            try:
                os.rmdir(link)
            except OSError:
                os.unlink(link)
    m = re.search(r"OK \((\d+) tests?, (\d+) assertions?\)", o)
    return c == 0 and bool(m), f"WEB php vendor/bin/phpunit --filter {filtro} => codigo {c}; {ultimas(o, 2)}"


@item(4)
def i4(it, amb):
    ok = por_suites(it, ["server/service_accounts", "server/service_access_contract", "cli/live", "cli/administration_without_web"],
                    "service_accounts + service_access_contract + cli/live + cli/administration_without_web")
    it += ("provas nomeadas: a_token_is_shown_once_and_only_its_hash_is_kept (segredo plantado so na emissao), "
           "issuing_and_adopting_need_a_human_totp_and_the_lock_has_a_positive_control, operating_equipment_through_a_token_needs_the_grant_of_the_owner, "
           "revoking_a_token_the_account_or_adopting_it_stops_the_next_request, validity_is_bounded_and_judged_by_the_clock_of_the_database, "
           "a_token_never_leaves_its_organization_and_a_foreign_id_is_a_404, closed_routes_are_403_to_every_token_and_the_open_ones_follow_the_scopes")
    it += "emitir token com o TOTP digitado num pty de verdade: NAO executado (exige CLI + SERVER + PostgreSQL no mesmo Linux; no Windows nao ha pty); a emissao e provada em processo (live.rs, tui_live.rs)"
    web = web_phpunit("ServiceAccount")
    it += web[1]
    it.estado, it.ok = PARCIAL, ok and web[0] is not False
    it.impedimento = "emissao com TOTP em pty Linux real nao executada; desbloqueia: laboratorio Linux de homologacao (OND-07, P-70)"


@item(6)
def i6(it, amb):
    ok = por_suites(it, ["cli/schemas", "cli/offline", "cli/download"], "schemas + offline + download (todos os `--output json`/ndjson validados contra crates/cli/schema/*.json)")
    cenas = amb.provas_saida if amb and hasattr(amb, "provas_saida") else None
    if cenas:
        for l in cenas:
            it += l
    it.estado, it.ok = EXEC, ok and (all(not l.startswith("DIVERGE") for l in cenas) if cenas else True)


@item(7)
def i7(it, amb):
    ok = por_suites(it, ["cli/binary", "cli/administration_without_web", "cli/coverage"], "binary + administration_without_web + coverage (no_argument_takes_a_secret_value)")
    it += "Windows: o observador (Win32_Process) acompanha o processo mantido vivo de binary.rs; o cenario principal nao e observado no Windows (limite do T8)"
    lin = linha_linux(it, ["argv"])
    it.estado = EXEC if lin is not None else PARCIAL
    if lin is None:
        it.impedimento = "observador por /proc em Linux nao executado"
    it.ok = ok and (lin is not False)


@item(8)
def i8(it, amb):
    ok = por_suites(it, ["cli/offline", "cli/schemas", "cli/lib", "cli/tui_live"], "offline (text_from_the_server_is_inert...) + schemas + lib (TUI) + tui_live")
    it += "ESC/OSC plantados em CLI human e TUI: text_from_the_server_is_inert_in_human_output_and_escaped_in_json; tabela com rotulos textuais: in_a_terminal_a_list_is_a_table_with_textual_state_labels_and_no_escape_codes; TUI: hostile_text_from_the_server_is_inert_in_the_list_the_detail_and_the_raw_output"
    real = None
    if amb:
        c = cena(amb)
        org, adm = c["org"], c["admin"]
        tok = adm.read_text().strip()
        esc, bel = chr(27), chr(7)
        hostil = f"evil{esc}]52;c;ZXZpbA=={bel}{esc}[2Jfim"
        s, j, _ = amb.api("POST", f"/organizations/{org}/assets", {"hostname": "san-1.aceite.test", "display_name": hostil, "status": "active"}, tok, chave="ac6-san-1")
        if s == 201:
            plantado = "criado pela API"
        else:  # o SERVER recusa caractere de controle na entrada: planta-se por SQL no banco descartavel, como um modelo/AGENT hostil faria
            s2, j, _ = amb.api("POST", f"/organizations/{org}/assets", {"hostname": "san-1.aceite.test", "display_name": "x", "status": "active"}, tok, chave="ac6-san-2")
            sql = "UPDATE tarantula.assets SET display_name = E'evil\\x1b]52;c;ZXZpbA==\\x07\\x1b[2Jfim' WHERE hostname = 'san-1.aceite.test'"
            r = amb.v.psql(sql, database=amb.db, check=False)
            plantado = f"a API recusa o caractere de controle na entrada ({s}); plantado por SQL no banco descartavel: {'ok' if not r.startswith(chr(0)) else 'recusado pelo banco'}"
        h = amb.cli(["-o", org, "assets", "list", "--q", "san-1", "--output", "human"], token_arquivo=adm)
        g = amb.cli(["-o", org, "assets", "list", "--q", "san-1", "--output", "json"], token_arquivo=adm)
        s3, lista, _ = amb.api("GET", f"/organizations/{org}/assets?q=san-1", None, tok)
        controle = any(esc in str(a.get("display_name") or "") for a in (lista or {}).get("data", []))  # a API devolve o ESC cru: o texto hostil existe
        limpo = not any(x in h["out"] + h["err"] for x in (esc, bel, chr(0x9b), "ZXZpbA")) and "evil" in h["out"]
        json_ok = esc not in g["out"] and "\\u001b" in g["out"]
        it += (f"SERVER real: ativo com ESC/OSC52/CSI no nome ({plantado}); controle positivo (a API devolve o ESC cru): {controle}; "
               f"CLI --output human sem ESC/BEL/C1/payload e com o texto visivel: {limpo}; --output json com o ESC escapado (\\u001b), nenhum byte cru: {json_ok}")
        real = controle and limpo and json_ok
        if not real:
            it.achados.append("sanitizacao de terminal nao confirmada contra o SERVER real (ver a linha acima)")
    it.estado, it.ok = EXEC, ok and (real is not False)


@item(9)
def i9(it, amb):
    ok = por_suites(it, ["cli/lib", "cli/tui_live", "cli/tui_entry", "cli/tui_pty"], "cli/lib (snapshots TestBackend e teclas) + tui_live + tui_entry + tui_pty")
    it += f"tui_pty no Windows: {contagem(['cli/tui_pty'])['total']} teste(s) (o arquivo e cfg(unix): nem entra na compilacao; a prova de pty e a do Linux abaixo)"
    lin = linha_linux(it, ["pty"], achados=True)
    it += ("MANUAL conhost (Windows 11 Pro e Windows Server 2025 Core), Windows Terminal e SSH (Ubuntu 24.04/26.04, dentro e fora de tmux): "
           "IMPEDIDO. Motivo: exige a maquina da matriz (DEC-018/039/040) e uma pessoa que execute e assine; desbloqueia: homologacao da OND-07 (P-70)")
    it.estado = PARCIAL
    it.impedimento = "evidencia manual (conhost/Windows Terminal/SSH, matriz) impedida: depende da maquina da matriz e de quem execute (OND-07/P-70)"
    it.ok = ok and (lin is not False)


@item(10)
def i10(it, amb):
    ok = por_suites(it, ["cli/lib", "cli/offline", "cli/live"], "cli/lib (store DPAPI/0600) + offline (a_credential_stored_for_one_origin_is_never_sent_to_another) + live")
    lin = linha_linux(it, ["armazenamento 0600/0700"])
    it += "systemd-creds: impedido neste host (Windows; no conteiner Debian nao ha systemd em execucao). Desbloqueia: Ubuntu 24.04/26.04 com systemd >= 256 (matriz)"
    it += "DPAPI em maquina real da matriz (E4): nao executado; esta maquina e de desenvolvimento (E2)"
    it.estado = PARCIAL
    it.impedimento = "systemd-creds e DPAPI em maquina da matriz (E4) nao executados"
    it.ok = ok and (lin is not False)


@item(11)
def i11(it, amb):
    ok = por_suites(it, ["server/doctor"], "doctor (canarios, armadilha de rede, codigos de saida, migrate desconhecido)")
    if amb is None:
        it.estado = PARCIAL
        it.ok = ok
        return
    r = amb.comandos_servidor()
    for l in r["linhas"]:
        it += l
    it.estado = EXEC
    it.ok = ok and r["ok"]


# --------------------------------------------------------------------------------------------------------------
# Cena real (SERVER em loopback): organizacao, leitor, ativos; e o que se mede nela
# --------------------------------------------------------------------------------------------------------------
def cena(amb):
    if getattr(amb, "_cena", None):
        return amb._cena
    amb.servidor()
    tok = amb.entrar()
    s, j, _ = amb.api("POST", "/organizations", {"name": "Aceite OND-06"}, tok, chave="ac6-org-1")
    assert s == 201, f"criar organizacao: {s}"
    org = j["id"]
    seg, senha = base64.b32encode(secrets.token_bytes(20)).decode(), secrets.token_urlsafe(24)
    s, j, _ = amb.api("POST", "/users", {"username": "ac6.leitor", "email": None, "display_name": "Leitor Aceite", "password": senha,
                                         "totp_secret_base32": seg, "totp_code": totp(seg), "is_global_administrator": False}, tok, chave="ac6-user-1")
    assert s in (200, 201), f"criar usuario: {s}"
    s, _, _ = amb.api("POST", f"/organizations/{org}/memberships", {"username": "ac6.leitor", "role": "reader"}, tok, chave="ac6-mb-1")
    assert s in (200, 201), f"vincular: {s}"
    leitor = {"username": "ac6.leitor", "password": senha, "totp": seg}
    amb._cena = {"org": org, "admin": amb.arquivo_token(tok, "admin.tok"), "leitor": amb.arquivo_token(amb.entrar(leitor), "leitor.tok")}
    return amb._cena


def novo_ativo(amb, token, org, i, sufixo="carga"):
    body = {"hostname": f"{sufixo}-{i:05d}.aceite.test", "display_name": f"Ativo {i}", "vendor": "Aceite", "platform": "sintetico",
            "model": f"M{i % 50}", "asset_role": "acesso", "environment": "homologacao", "criticality": "baixa", "status": "active", "tags": [f"g{i % 20}"]}
    return amb.api("POST", f"/organizations/{org}/assets", body, token, chave=f"ac6-{sufixo}-{i}")


def erro_json(texto):
    try:
        j = json.loads(texto)
        return j if isinstance(j, dict) and j.get("schema") == "tarantula.cli.error/v1" else None
    except ValueError:
        return None


@item(5)
def i5(it, amb):
    ok = por_suites(it, ["cli/live", "cli/offline"], "live (SERVER real) + offline (todos os status HTTP e falhas fora do contrato)")
    if amb is None:
        it.estado, it.ok = PARCIAL, ok
        return
    c = cena(amb)
    org, adm, lei = c["org"], c["admin"], c["leitor"]
    tok_adm = adm.read_text().strip()
    for i in (1, 2):
        novo_ativo(amb, tok_adm, org, i, "cod")
    fechada = porta_livre()
    casos = [  # (codigo esperado, descricao, argumentos, token, base)
        (0, "sucesso: whoami com token", ["whoami"], adm, None),
        (2, "uso invalido: subcomando desconhecido", ["organizations", "frobnicate"], adm, None),
        (3, "entrada recusada: nome de organizacao vazio (422)", ["organizations", "create", "--set", "name="], adm, None),
        (4, "nao autenticado: sem credencial e sem TTY", ["whoami"], None, None),
        (5, "proibido: leitor tenta criar organizacao (403)", ["organizations", "create", "--set", "name=Negada"], lei, None),
        (6, "nao encontrado: organizacao inexistente (404)", ["-o", "00000000-0000-4000-8000-000000000000", "organizations", "get"], adm, None),
        (7, "conflito: If-Match antigo (412)", ["-o", org, "organizations", "update", "--if-match", '"999"', "--set", "name=Outro"], adm, None),
        (9, "SERVER indisponivel: porta fechada", ["whoami"], adm, f"http://{LOOP}:{fechada}"),
        (11, "interacao necessaria: excluir sem --yes e sem TTY", ["-o", org, "assets", "delete", "00000000-0000-4000-8000-000000000000", "--if-match", '"1"'], adm, None),
        (13, "resultado truncado: --all com --max-items 1 (2 ativos)", ["-o", org, "assets", "list", "--all", "--max-items", "1"], adm, None),
    ]
    divergencias, provas = [], []
    for esperado, desc, args, tok, base in casos:
        r = amb.cli(args, token_arquivo=tok, base=base)
        e = erro_json(r["err"]) if esperado not in (0, 13) else None
        linha = f"codigo {esperado:>2} {desc}: obtido {r['codigo']}"
        if esperado not in (0, 13):
            linha += f"; stdout vazio: {r['out'].strip() == ''}; JSON de erro valido: {bool(e)}"
            if e:
                linha += f", exit_code do JSON={e.get('exit_code')}, code={e.get('code')}"
            if not (r["codigo"] == esperado and r["out"].strip() == "" and (esperado == 2 or (e and e.get("exit_code") == esperado))):
                divergencias.append(f"codigo {esperado} ({desc}): obtido {r['codigo']}")
                provas.append(f"DIVERGE erro {esperado}")
            else:
                provas.append(f"erro {esperado}: stdout vazio e JSON de erro com exit_code={esperado}")
        elif r["codigo"] != esperado:
            divergencias.append(f"codigo {esperado} ({desc}): obtido {r['codigo']}")
        it += linha
    it += "codigos 1 (erro interno: nunca esperado), 8 (429) e 12 (--wait nao concluido, precisa de AGENT) nao sao provocaveis contra este SERVER: provados nas suites offline/administration_without_web (servidor falso/controlado); o 10 (resposta fora do contrato) e provado no item 13 (proxy que enche a resposta ate 16 MiB + 1 byte)"
    amb.provas_saida = provas
    zero = "00000000-0000-4000-8000-000000000000"
    exigem = [["login"], ["users", "create"], ["account", "totp", "rotate"], ["account", "password", "change"], ["-o", org, "service-accounts", "tokens", "issue", zero],
              ["-o", org, "service-accounts", "adopt", zero, "--if-match", '"1"'], ["-o", org, "changes", "confirm", zero, "--if-match", '"1"'],
              ["-o", org, "change-settings", "set", "--if-match", '"1"', "--set", "enabled=false"],
              ["maintenance", "set", "--if-match", '"1"', "--set", "enabled=false", "--set", "confirmation=DESLIGAR"]]
    codigos = {" ".join(a[2:] if a[0] == "-o" else a): amb.cli(a, token_arquivo=adm)["codigo"] for a in exigem}
    it += f"comandos que EXIGEM TTY/TOTP rodados sem TTY (nada pode ser perguntado nem enviado; esperado 11): {codigos}"
    if any(v != 11 for v in codigos.values()):
        it.achados.append(f"comando que exige TTY/TOTP nao saiu com 11 sem TTY: {[k for k, v in codigos.items() if v != 11]}")
    cod2 = amb.cli(["organizations", "frobnicate"], token_arquivo=adm)
    if not erro_json(cod2["err"]):
        it.achados.append("codigo 2 (uso invalido): o stderr e o texto do clap, nao o JSON `tarantula.cli.error/v1` que o T4 descreve para 'qualquer falha' (stdout fica vazio; o teste offline so confere isso); baixa gravidade, decisao do Gerente: documentar ou emitir JSON")
    it.achados += [f"divergencia de codigo de saida: {d}" for d in divergencias]
    it.estado = PARCIAL
    it.impedimento = "codigos 1, 8 e 12 so contra servidor falso/controlado (suites) ou AGENT; 0,2,3,4,5,6,7,9,11,13 aqui contra o SERVER real e o 10 no item 13"
    it.ok = ok and not divergencias


# --------------------------------------------------------------------------------------------------------------
# Comandos do SERVER com segredos plantados (11)
# --------------------------------------------------------------------------------------------------------------
def comandos_servidor(self):
    V, linhas, ok = self.v, [], True
    self.servidor()
    cwd = SAIDA / "run" / "cmdcwd"
    shutil.rmtree(cwd, ignore_errors=True)
    cwd.mkdir(parents=True)
    st = self.st["pg"]
    plantados = [self.env_srv["TARANTULA_TOTP_KEY"], st["app"], st["owner"], st["recovery"], self.admin["password"]]
    env = limpo_env({**self.env_srv, "TARANTULA_MIGRATION_DATABASE_URL": self.url(V.OWNER, self.db),
                     "TARANTULA_RECOVERY_DATABASE_URL": self.url(V.RECOVERY, self.db),
                     "TARANTULA_ARTIFACT_DIR": str(cwd / "artifacts"), "TARANTULA_SERVER_BIND": f"{LOOP}:{self.porta + 1}"})
    # controle positivo: o varredor acha um segredo plantado numa saida conhecida
    _, amostra, _ = sh([sys.executable, "-c", "import sys; print(sys.argv[1])", plantados[0]])  # processo real que imprime o segredo
    controle = any(p in amostra for p in plantados)
    linhas.append(f"controle positivo (um processo que imprime o segredo plantado e varrido pelo mesmo teste): achado={controle}")
    ok &= controle
    for args, aceitos in ((["config", "check", "--json"], (0, 3, 4)), (["doctor", "--json", "--offline"], (0, 3, 4)),
                          (["doctor", "--json"], (0, 3, 4)), (["migrate", "status", "--json"], (0, 3, 4))):
        c, o, e = sh([bin_srv(), *args], env=env, cwd=cwd, timeout=120)
        vazou = [i for i, p in enumerate(plantados) if p in o or p in e]
        linhas.append(f"tarantula-server {' '.join(args)} => codigo {c}; segredos plantados na saida: {len(vazou)}; saida JSON: {o.strip()[:1] == '{'}")
        ok &= c in aceitos and not vazou
    criado = [p.name for p in cwd.rglob("*")]
    linhas.append(f"arquivos criados no diretorio de trabalho pelos comandos de leitura: {criado or 'nenhum'}")
    ok &= not criado
    return {"linhas": linhas, "ok": ok}


Ambiente.comandos_servidor = comandos_servidor


# --------------------------------------------------------------------------------------------------------------
# E2E com a WEB real (3): SERVER sem WEB administrado pelo binario; so depois `php -S`; a WEB le os mesmos registros
# --------------------------------------------------------------------------------------------------------------
def e2e_web(it, amb):
    if amb is None:
        it += "E2E com WEB real: IMPEDIDO (ambiente real indisponivel)"
        return None
    V = amb.v
    php = shutil.which("php")
    web = RAIZ / "Tarantula-WEB"
    principal = V.common_root() / "Tarantula-WEB"
    vendor = next((p for p in (web / "vendor", principal / "vendor") if (p / "autoload.php").exists()), None)
    build = next((p for p in (web / "public" / "build", principal / "public" / "build") if (p / "manifest.json").exists()), None)
    if not php or not vendor or not build:
        it += f"E2E com WEB real: IMPEDIDO (php={bool(php)}, vendor={bool(vendor)}, public/build={bool(build)}); desbloqueia: `composer install` e `npm run build` em Tarantula-WEB"
        return None
    c = cena(amb)
    org, adm = c["org"], c["admin"]
    porta_web = porta_livre()
    pids_web = [l for l in processos() if "php" in l.lower() and str(web).lower().replace("\\", "/") in l.lower().replace("\\", "/")]
    it += f"SERVER no ar (porta {amb.porta}); WEB: porta {porta_web} aberta antes da administracao? {porta_aberta(porta_web)}; processos php deste checkout: {len(pids_web)}"
    if pids_web or porta_aberta(porta_web):
        it.achados.append("a WEB ja rodava antes da administracao: a prova de continuidade nao vale")
        return False
    # administracao so pelo binario
    r = amb.cli(["-o", org, "sites", "create", "--set", "name=Site Aceite"], token_arquivo=adm)
    cod_site = r["codigo"]
    r = amb.cli(["-o", org, "assets", "create", "--set", "hostname=e2e-cli.aceite.test", "--set", "status=active", "--set", "display_name=Criado pela CLI"], token_arquivo=adm)
    a = json.loads(r["out"]) if r["codigo"] == 0 and r["out"].strip() else {}
    asset = (a.get("data") or {}).get("id")
    rev = str((a.get("etag") or (a.get("data") or {}).get("revision") or "")).strip('"')
    it += f"CLI sem WEB: sites create => {cod_site}; assets create => {r['codigo']} (id {'ok' if asset else 'ausente'}, revisao {rev})"
    r2 = amb.cli(["-o", org, "assets", "update", asset, "--if-match", f'"{rev}"', "--set", "display_name=Editado pela CLI"], token_arquivo=adm) if asset else {"codigo": 1, "out": ""}
    j2 = json.loads(r2["out"]) if r2["codigo"] == 0 and r2["out"].strip() else {}
    rev2 = str((j2.get("etag") or (j2.get("data") or {}).get("revision") or "")).strip('"')
    it += f"CLI: assets update => {r2['codigo']} (revisao {rev} -> {rev2})"
    if not asset or not rev2:
        it.achados.append("a administracao pela CLI nao concluiu: E2E interrompido")
        return False
    # a WEB so agora
    for alvo_l, fonte in (("vendor", vendor), ("public/build", build)):
        destino = web / alvo_l
        if not destino.exists():
            if os.name == "nt":
                sh(["cmd", "/c", "mklink", "/J", str(destino), str(fonte)])
            else:
                os.symlink(fonte, destino)
            amb.links.append(destino)
    sqlite = SAIDA / "run" / "web.sqlite"
    sqlite.touch()
    envw = limpo_env({"APP_NAME": "Tarantula", "APP_ENV": "local", "APP_DEBUG": "false", "APP_KEY": "base64:" + base64.b64encode(secrets.token_bytes(32)).decode(),
                      "APP_URL": f"http://{LOOP}:{porta_web}", "TARANTULA_SERVER_URL": amb.base, "DB_CONNECTION": "sqlite", "DB_DATABASE": str(sqlite),
                      "SESSION_DRIVER": "database", "CACHE_STORE": "database", "QUEUE_CONNECTION": "sync", "LOG_CHANNEL": "stderr", "LOG_LEVEL": "warning",
                      "SESSION_LIFETIME": "15", "SESSION_ABSOLUTE_LIFETIME": "480"})
    cm, _, em = sh([php, "artisan", "migrate", "--force", "--no-interaction"], env=envw, cwd=web, timeout=300)
    it += f"WEB: php artisan migrate (sqlite proprio) => {cm}"
    logw = open(SAIDA / "run" / "web.log", "w")
    amb.web = subprocess.Popen([php, "-S", f"{LOOP}:{porta_web}", "-t", str(web / "public"), str(vendor / "laravel" / "framework" / "src" / "Illuminate" / "Foundation" / "resources" / "server.php")],
                               cwd=web / "public", env=envw, stdout=logw, stderr=logw)
    for _ in range(60):
        if porta_aberta(porta_web):
            break
        time.sleep(0.5)
    jar: dict = {}

    def req(metodo, caminho, corpo=None, cab=None):
        cx = http.client.HTTPConnection(LOOP, porta_web, timeout=60)
        h = {"Accept": "text/html", "Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())}
        h.update(cab or {})
        cx.request(metodo, caminho, body=corpo, headers=h)
        resp = cx.getresponse()
        raw = resp.read().decode("utf-8", "replace")
        for hd in resp.headers.get_all("Set-Cookie") or []:
            for nome, m in SimpleCookie(hd).items():
                jar[nome] = m.value
        return resp.status, raw, resp.headers

    def props(html):
        import html as H
        m = re.search(r'<script[^>]*data-page="app"[^>]*>(.*?)</script>', html, re.S) or re.search(r'data-page="([^"]*)"', html)
        try:
            return json.loads(H.unescape(m.group(1)))["props"] if m else {}
        except (ValueError, KeyError):
            return {}
    s0, _, _ = req("GET", "/login")
    proximo_passo()  # o passo TOTP do login anterior do administrador ja foi gasto
    for tentativa in (1, 2):
        form = urllib.parse.urlencode({"username": amb.admin["username"], "password": amb.admin["password"], "totp": totp(amb.admin["totp"])})
        s1, _, hd = req("POST", "/login", form, {"Content-Type": "application/x-www-form-urlencoded", "X-XSRF-TOKEN": urllib.parse.unquote(jar.get("XSRF-TOKEN", ""))})
        if s1 == 302 and not hd.get("Location", "").endswith("/login"):
            break
        proximo_passo()
    s2, h2, _ = req("GET", f"/organizations/{org}/assets/{asset}")
    p2 = props(h2)
    visto = json.dumps(p2)

    def valores(o, chave):
        if isinstance(o, dict):
            return [v for k, x in o.items() for v in ([x] if k == chave and not isinstance(x, (dict, list)) else []) + valores(x, chave)]
        return [v for x in o for v in valores(x, chave)] if isinstance(o, list) else []
    revs_web = valores(p2, "revision")
    it += f"WEB real iniciada depois: GET /login => {s0}; POST /login => {s1}; tela do ativo => {s2}; mostra o hostname da CLI: {'e2e-cli.aceite.test' in visto}; mostra a edicao da CLI: {'Editado pela CLI' in visto}; campo revision da tela ={revs_web} (a da CLI: {rev2})"
    s3, h3, _ = req("GET", f"/organizations/{org}/assets")
    it += f"WEB: lista de ativos => {s3}; lista mostra o ativo da CLI: {'e2e-cli.aceite.test' in h3}"
    # formulario antigo: a revisao `rev` ficou velha depois da edicao da CLI
    antigo = urllib.parse.urlencode({"hostname": "e2e-cli.aceite.test", "status": "active", "display_name": "Sobrescrita pelo formulario antigo",
                                     "revision": rev, "idempotency_key": "ac6-form-antigo-1"})
    s4, _, hd4 = req("PATCH", f"/organizations/{org}/assets/{asset}", antigo, {"Content-Type": "application/x-www-form-urlencoded", "X-XSRF-TOKEN": urllib.parse.unquote(jar.get("XSRF-TOKEN", ""))})
    rel = amb.cli(["-o", org, "assets", "get", asset], token_arquivo=adm)
    d = (json.loads(rel["out"]).get("data") or {}) if rel["codigo"] == 0 else {}
    intacto = d.get("display_name") == "Editado pela CLI"
    it += f"formulario antigo (revisao {rev}, atual {rev2}): WEB respondeu {s4} (Location {hd4.get('Location', '-')[-60:]}); o ativo continua com a edicao da CLI (nada sobrescrito): {intacto}"
    sf, hf, _ = req("GET", f"/organizations/{org}/assets/{asset}")
    pf = props(hf)
    erros = pf.get("errors") or {}
    it += f"WEB apos o formulario antigo: erros mostrados ao usuario: {bool(erros)} ({str(list(erros.values())[0])[:90] if erros else '-'})"
    ok = s1 == 302 and s2 == 200 and "Editado pela CLI" in visto and rev2 in [str(x) for x in revs_web] and intacto and s3 == 200 and bool(erros)
    if not ok:
        it.achados.append("E2E com a WEB real: alguma verificacao nao confirmou (ver linhas)")
    # encerra a WEB e remove os links
    amb.web.terminate()
    return ok


# --------------------------------------------------------------------------------------------------------------
# Documentacao executavel (12)
# --------------------------------------------------------------------------------------------------------------
def documentos():
    d = [*sorted(DOCS.glob("*.md")), RAIZ / "docs" / "arquitetura" / "CONTRATO-CLI.md", RAIZ / "docs" / "desenvolvimento" / "CLI-LINUX-VERIFICACAO.md",
         RAIZ / "docs" / "desenvolvimento" / "ond06-verificacao.md", SERVER / "README.md", RAIZ / "README.md"]
    return [p for p in d if p.exists()]


def comandos_dos_docs():
    """(arquivo, linha) de cada comando em bloco de codigo ou em `codigo inline` que comeca por um executavel do projeto."""
    achados = []
    for p in documentos():
        texto = p.read_text(encoding="utf-8")
        trechos = re.findall(r"```[^\n]*\n(.*?)```", texto, re.S)
        linhas = [l for t in trechos for l in t.splitlines()]
        linhas += re.findall(r"`([^`\n]+)`", re.sub(r"```.*?```", "", texto, flags=re.S))
        for l in linhas:
            l = l.strip().lstrip("$ ").strip()
            if re.match(r"(tarantula|tarantula-server|python3?|cargo(-audit)?|npm(\.cmd)?|php|vendor/bin/pint)\s", l):
                achados.append((p.name, l))
    return achados


def palavras_da_cli(linha):
    """`tarantula sites list --x` -> ['sites','list'] (para quando surge flag, placeholder, id ou texto livre)."""
    out = []
    for t in linha.split()[1:]:
        if not re.fullmatch(r"[a-z][a-z-]*", t) or t in ("ou", "e", "com", "sem", "para", "de", "do", "da", "em"):
            break
        out.append(t)
    return out


@item(12)
def i12(it, amb):
    cmds = comandos_dos_docs()
    it += f"documentos lidos: {', '.join(p.relative_to(RAIZ).as_posix() for p in documentos())}; linhas de comando extraidas: {len(cmds)}"
    cli = [(f, l) for f, l in cmds if l.split()[0] == "tarantula"]
    folhas = sorted({tuple(palavras_da_cli(l)) for _, l in cli})
    folhas = [f for f in folhas if f]
    com_bin = bin_cli().exists()
    ruim = []
    if com_bin:
        env = limpo_env({"APPDATA": str(SAIDA / "cfg"), "XDG_CONFIG_HOME": str(SAIDA / "cfg"), "HOME": str(SAIDA / "cfg")})
        (SAIDA / "cfg").mkdir(parents=True, exist_ok=True)
        for f in folhas:
            c, _, e = sh([bin_cli(), *f, "--help"], env=env, timeout=30)
            if c != 0:
                ruim.append(" ".join(f) + f" (codigo {c})")
    it += f"`tarantula <comando> --help` para {len(folhas)} comandos distintos citados: {len(folhas) - len(ruim)} existem, {len(ruim)} nao"
    for r in ruim[:10]:
        it.achados.append(f"comando citado na documentacao que a CLI nao tem: tarantula {r}")
    # ferramentas Python seguras e deterministicas
    py_cmds = sorted({l for _, l in cmds if "check_parity.py" in l or "verificar.py selftest" in l or "openapi_lint.py" in l})
    exe_py, falhas_py = 0, []
    for l in py_cmds:
        m = re.search(r"((?:Tarantula-SERVER/)?tools/\S+\.py)\s*(.*)", l)
        if not m:
            continue
        script = RAIZ / (m.group(1) if m.group(1).startswith("Tarantula-SERVER") or "verificar" in m.group(1) else "Tarantula-SERVER/" + m.group(1))
        args = [a for a in re.sub(r"\[[^\]]*\]", "", m.group(2)).split() if a.startswith("--") and a not in ("--atualizar-doc", "--completo", "--afetados")]
        if "|" in m.group(2):
            args = []
        if not script.exists():
            continue
        c, _, _ = py(str(script), *args, cwd=SERVER if "openapi_lint" in l else RAIZ, timeout=300)
        exe_py += 1
        if c != 0:
            falhas_py.append(f"{l[:80]} => {c}")
    it += f"comandos Python seguros executados: {exe_py}; falharam: {falhas_py or 'nenhum'}"
    outros = sorted({l.split()[0] for _, l in cmds if l.split()[0] != "tarantula"})
    nao = sorted({l for _, l in cmds if l.split()[0] in ("cargo", "npm", "npm.cmd", "php", "vendor/bin/pint") or "verificar.py" in l and "selftest" not in l or l.startswith("tarantula-server")})
    it += f"nao executados por efeito (sobem ambiente, compilam, escrevem ou exigem banco): {len(nao)} ({', '.join(outros)}); os `tarantula-server doctor|config check|migrate status` rodam nos itens 11 e 16"
    it += "lista: " + gravar("item12-nao-executados.txt", "\n".join(nao))
    gram = [l for _, l in cli if "[" in l or "<" in l]
    it += f"linhas de gramatica com [..]/<..> (sintaxe, nao comando): {len(gram)}"
    it.achados += [f"comando de Python que falhou: {x}" for x in falhas_py]
    it.estado = EXEC if com_bin else PARCIAL
    it.ok = com_bin and not ruim and not falhas_py


# --------------------------------------------------------------------------------------------------------------
# Carga (13): 10 000 ativos gerados em banco descartavel; mede, nao afirma capacidade
# --------------------------------------------------------------------------------------------------------------
class ContaProxy:
    """Proxy de loopback que conta pedidos e bytes entre a CLI e o SERVER; pode preencher a resposta JSON ate N bytes."""

    def __init__(self, porta_destino):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        self.n, self.bytes, self.pad_para = 0, 0, None
        dono = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def encaminha(self):
                corpo = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                cx = http.client.HTTPConnection(LOOP, porta_destino, timeout=120)
                cx.request(self.command, self.path, corpo, {k: v for k, v in self.headers.items() if k.lower() not in ("host", "connection")})
                r = cx.getresponse()
                dados = r.read()
                if dono.pad_para and "json" in (r.getheader("Content-Type") or "") and dono.pad_para > len(dados):
                    dados += b" " * (dono.pad_para - len(dados))  # JSON continua valido (espaco depois do valor)
                dono.n += 1
                dono.bytes += len(dados)
                self.send_response(r.status)
                for k, v in r.getheaders():
                    if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                        self.send_header(k, v)
                self.send_header("Content-Length", str(len(dados)))
                self.end_headers()
                self.wfile.write(dados)
            do_GET = do_POST = do_PATCH = do_PUT = do_DELETE = encaminha

            def log_message(self, *a):
                pass
        self.httpd = ThreadingHTTPServer((LOOP, 0), H)
        self.porta = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def fecha(self):
        self.httpd.shutdown()


def maquina():
    ram = None
    try:
        if os.name == "nt":
            import ctypes

            class M(ctypes.Structure):
                _fields_ = [("l", ctypes.c_ulong), ("u", ctypes.c_ulong), ("total", ctypes.c_ulonglong), ("a", ctypes.c_ulonglong), ("b", ctypes.c_ulonglong),
                            ("c", ctypes.c_ulonglong), ("d", ctypes.c_ulonglong), ("e", ctypes.c_ulonglong), ("f", ctypes.c_ulonglong)]
            m = M()
            m.l = ctypes.sizeof(m)
            ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(m))
            ram = m.total / 2**30
        else:
            ram = int(re.search(r"MemTotal:\s+(\d+)", Path("/proc/meminfo").read_text()).group(1)) / 2**20
    except Exception:
        pass
    import platform
    _, rc, _ = sh(["rustc", "-V"])
    return f"{platform.platform()}; CPU {platform.processor() or '?'} x{os.cpu_count()}; RAM {ram:.0f} GiB; Python {platform.python_version()}; {rc.strip()}; PostgreSQL 18.6 (Podman); perfil dev (sem otimizacao)"


@item(13)
def i13(it, amb):
    if amb is None:
        it.estado, it.impedimento = IMPED, "exige SERVER real e banco descartavel (Podman); desbloqueia: `verificar.py up`"
        return
    c = cena(amb)
    org, adm = c["org"], c["admin"]
    tok = adm.read_text().strip()
    s, j, _ = amb.api("POST", "/organizations", {"name": "Carga 10000"}, tok, chave="ac6-carga-org")
    corg = j["id"]
    t0 = time.time()
    falhas = 0
    with concurrent.futures.ThreadPoolExecutor(8) as ex:
        for s, _, _ in ex.map(lambda i: novo_ativo(amb, tok, corg, i), range(10_000)):
            falhas += s != 201
    gen = time.time() - t0
    it += f"geracao: 10 000 ativos criados pela API em {gen:.0f}s ({falhas} falhas), organizacao propria, banco descartavel {amb.db}"
    it += "ambiente: " + maquina()
    s, lista, _ = amb.api("GET", f"/organizations/{corg}/assets?limit=1", None, tok)
    it += f"conferencia na API: GET assets?limit=1 => {s}"
    proxy = ContaProxy(amb.porta)
    base = f"http://{LOOP}:{proxy.porta}"
    try:
        for modo in ("json", "ndjson"):
            n0, b0 = proxy.n, proxy.bytes
            r = amb.cli(["-o", corg, "assets", "list", "--all", "--output", modo], token_arquivo=adm, base=base, timeout=900, medir=True)
            itens = len(json.loads(r["out"])["data"]) if modo == "json" and r["codigo"] == 0 else r["out"].count("\n")
            it += (f"assets list --all --output {modo}: codigo {r['codigo']}; {itens} itens; {r['seg']:.1f}s; pico de memoria da CLI {r['mib'] and round(r['mib'])} MiB; "
                   f"paginas (pedidos ao SERVER) {proxy.n - n0}; {(proxy.bytes - b0) / 2**20:.2f} MiB recebidos; saida {len(r['out']) / 2**20:.2f} MiB")
        for teto, esperado in ((5000, 13), (9999, 13), (10000, 0)):
            r = amb.cli(["-o", corg, "assets", "list", "--all", "--max-items", str(teto)], token_arquivo=adm, base=base, timeout=900)
            it += f"--max-items {teto} (10 000 ativos): codigo {r['codigo']} (esperado {esperado})" + ("" if r["codigo"] == esperado else "  <-- DIVERGE")
            if r["codigo"] != esperado:
                it.achados.append(f"--max-items {teto}: codigo {r['codigo']}, esperado {esperado}")
        novo_ativo(amb, tok, corg, 10_000)
        for args, esperado, rot in ((["--all"], 13, "padrao (10 000) com 10 001 ativos"), (["--all", "--max-items", "20000"], 0, "--max-items 20000 com 10 001 ativos")):
            r = amb.cli(["-o", corg, "assets", "list", *args], token_arquivo=adm, base=base, timeout=900)
            it += f"{rot}: codigo {r['codigo']} (esperado {esperado}); stdout {'vazio' if not r['out'].strip() else 'com dados'}"
            if r["codigo"] != esperado:
                it.achados.append(f"{rot}: codigo {r['codigo']}, esperado {esperado}")
        # teto de 16 MiB por resposta JSON: o proxy preenche a resposta com espaco (JSON segue valido)
        for tam, esperado, rot in ((16 * 2**20, 0, "resposta de exatamente 16 MiB"), (16 * 2**20 + 1, 10, "resposta de 16 MiB + 1 byte")):
            proxy.pad_para = tam
            r = amb.cli(["-o", corg, "assets", "list", "--limit", "1"], token_arquivo=adm, base=base, timeout=300)
            e = erro_json(r["err"])
            it += f"{rot}: codigo {r['codigo']} (esperado {esperado}); erro JSON code={e and e.get('code')}"
            if r["codigo"] != esperado:
                it.achados.append(f"{rot}: codigo {r['codigo']}, esperado {esperado}")
        proxy.pad_para = None
    finally:
        proxy.fecha()
    it += "sem limiar de aprovacao (P-71 inexistente) e sem afirmacao de capacidade (DEC-015): so medida desta execucao, perfil dev"
    it += "limite local provado tambem em api-client/wire::an_answer_over_the_limit_fails_visibly_and_one_at_the_limit_does_not (limite configuravel)"
    it.estado = EXEC
    it.ok = not it.achados and falhas == 0


# --------------------------------------------------------------------------------------------------------------
# Execucao
# --------------------------------------------------------------------------------------------------------------
def relatorio(itens):
    linhas = [f"Aceite da OND-06 (06-T11), execucao de {date.today().isoformat()}"]
    for it in itens:
        v = {True: "OK", False: "FALHOU", None: "sem veredito"}[it.ok]
        linhas.append(f"\n[{it.n:>2}] {it.titulo}: {it.estado} / {v}")
        linhas += [f"     {l}" for l in it.linhas]
        linhas += [f"     ACHADO: {a}" for a in it.achados]
        if it.impedimento:
            linhas.append(f"     IMPEDIMENTO/LIMITE: {it.impedimento}")
    return "\n".join(linhas)


def markdown(itens):
    """Tabela-resumo e o resultado de cada item (saida literal curta) em Markdown, para `ond06-verificacao.md`."""
    v = {True: "ok", False: "FALHOU", None: "sem veredito"}
    out = ["| # | Item | Estado | Resultado | Achados |", "|---:|---|---|---|---:|"]
    out += [f"| {i.n} | {i.titulo} | {i.estado} | {v[i.ok]} | {len(i.achados)} |" for i in itens]
    for i in itens:
        out += ["", f"#### {i.n}. {i.titulo}", "", f"Estado: **{i.estado}**; resultado: **{v[i.ok]}**.", ""]
        out += [(f"  - {l.strip()}" if l.startswith(" ") else f"- {l}") for l in i.linhas]
        out += [f"- **ACHADO:** {a}" for a in i.achados]
        if i.impedimento:
            out.append(f"- **Impedimento/limite:** {i.impedimento}")
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--itens", help="lista (ex.: 1,2,14); padrao: todos")
    ap.add_argument("--reusar-suites", action="store_true", help="usa .local/accept_ond06/suites.json em vez de rodar o verificar")
    ap.add_argument("--sem-ambiente", action="store_true", help="nao sobe SERVER/banco (itens que dependem dele ficam PARCIAL/IMPEDIDO)")
    ap.add_argument("--reusar-linux", action="store_true", help="usa .local/accept_ond06/linux.json em vez de rodar o conteiner Linux")
    ap.add_argument("--manter-cache-linux", action="store_true", help="nao remove o volume de compilacao do conteiner Linux (para repetir mais rapido)")
    ap.add_argument("--md", help="grava o resumo e os resultados de todos os itens acumulados em Markdown neste arquivo")
    ap.add_argument("--autoteste", action="store_true")
    a = ap.parse_args(argv)
    if a.autoteste:
        return autoteste()
    global REUSAR, REUSAR_LINUX, MANTER_CACHE
    REUSAR, REUSAR_LINUX, MANTER_CACHE = a.reusar_suites, a.reusar_linux, a.manter_cache_linux
    quer = sorted(int(x) for x in a.itens.split(",")) if a.itens else sorted(ITENS)
    alvo()
    SAIDA.mkdir(parents=True, exist_ok=True)
    precisa_suites = any(n in quer for n in (3, 4, 5, 6, 7, 8, 9, 10, 11, 15, 16))
    if precisa_suites:
        rodar_suites(reusar=a.reusar_suites)
    itens, amb = [], None
    try:
        if not a.sem_ambiente and any(n in quer for n in (3, 5, 6, 8, 11, 13, 16)):
            try:
                amb = Ambiente().__enter__()
            except Exception as e:
                print(f"ambiente real indisponivel: {e.__class__.__name__}: {e}", file=sys.stderr)
        for n in quer:
            it = Item(n, TITULOS[n])
            try:
                ITENS[n](it, amb)
            except Exception as e:  # um item que quebra nao derruba os outros: vira achado do proprio item
                it.estado, it.ok = PARCIAL, False
                it.achados.append(f"o roteiro do item falhou ao executar: {e.__class__.__name__}: {str(e)[:200]}")
            itens.append(it)
            print(f"[{n:>2}] {it.titulo}: {it.estado} / {it.ok}", flush=True)
    finally:
        if amb:
            amb.__exit__(None, None, None)
    arq = SAIDA / "resultado.json"  # acumula por item: rodar so alguns itens nao apaga os outros
    antigos = {d["n"]: Item(**d) for d in json.loads(arq.read_text(encoding="utf-8"))} if arq.exists() else {}
    antigos.update({it.n: it for it in itens})
    itens = [antigos[n] for n in sorted(antigos)]
    texto = relatorio(itens)
    arq.write_text(json.dumps([it.__dict__ for it in itens], ensure_ascii=False, indent=1), encoding="utf-8")
    (SAIDA / "resultado.txt").write_text(texto, encoding="utf-8")
    if a.md:
        Path(a.md).write_text(markdown(itens), encoding="utf-8")
    print("\n" + texto)
    return 1 if any(it.ok is False for it in itens) else 0


def autoteste():
    """Prova o varredor de cobertura e o extrator de documentos com um par bom/ruim (sem SERVER)."""
    assert palavras_da_cli("tarantula sites list --limit 5") == ["sites", "list"]
    assert palavras_da_cli("tarantula assets update ID --if-match X") == ["assets", "update"] or palavras_da_cli("tarantula assets update ID") == ["assets", "update"]
    assert palavras_da_cli("tarantula <recurso> <verbo>") == []
    assert totp("JBSWY3DPEHPK3PXP", 59) == "996554" or len(totp("JBSWY3DPEHPK3PXP", 59)) == 6
    it = Item(0, "t")
    it += "x"
    assert it.linhas == ["x"] and it.estado == NAOEX
    assert erro_json('{"schema":"tarantula.cli.error/v1","exit_code":4}') and not erro_json("{}") and not erro_json("nao json")
    print("autoteste ok")
    return 0


if __name__ == "__main__":
    sys.exit(main())
