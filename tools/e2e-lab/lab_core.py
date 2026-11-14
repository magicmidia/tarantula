#!/usr/bin/env python3
"""Laboratorio ponta a ponta (trilha E2ELAB): SERVER real + AGENT real (Linux, mTLS real, inscricao real) + personas.

Tudo dentro de contêineres Podman em rede INTERNA (`tarantula_e2elab_net`, sem saida); nada toca rede externa, outro projeto
ou equipamento real. Recursos novos levam o prefixo `tarantula_e2elab_` e `down` so remove o que tem esse prefixo.
Segredos descartaveis (chaves, senhas, TOTP) ficam so em `.local/e2elab/` (ignorado pelo Git) e nunca sao impressos.
So biblioteca padrao (DEC-012: Python so em ferramenta). Estilo de `Tarantula-SERVER/tools/accept_ond06.py`.

Uso (raiz do repositorio):
    python -X utf8 tools/e2e-lab/e2e_lab.py build          # compila SERVER/CLI/AGENT/ferramentas para Linux (contêiner Rust)
    python -X utf8 tools/e2e-lab/e2e_lab.py up             # sobe a pilha (idempotente) e semeia os dados
    python -X utf8 tools/e2e-lab/e2e_lab.py run [--cenarios 1,2,3,4,5]   # roda os cenarios, imprime evidencia literal
    python -X utf8 tools/e2e-lab/e2e_lab.py down           # remove contêineres, pod, rede, volumes e .local/e2elab
    python -X utf8 tools/e2e-lab/e2e_lab.py selftest       # verificacoes sem contêiner
Codigo de saida: 0 sem falha, 1 algum cenario FALHOU, 2 uso/ambiente. IMPEDIDO e NAO EXECUTADO nao sao "ok".
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import struct
import subprocess
import sys
import tarfile
import time
import uuid
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]
AQUI = Path(__file__).resolve().parent
LOCAL = RAIZ / ".local" / "e2elab"
SIM = RAIZ / ".local" / "lab-sim" / "sim"
LAB_SIM = RAIZ / "docs" / "desenvolvimento" / "lab-sim"

# O prefixo pode ser outro por trilha (`TARANTULA_E2ELAB_PREFIX=tarantula_ace34_`): duas trilhas nao compartilham contêineres,
# pod, rede nem volumes. Precisa ser `tarantula_<letras/digitos>_` e nunca um dos prefixos de outro projeto.
P = os.environ.get("TARANTULA_E2ELAB_PREFIX", "tarantula_e2elab_")
if not re.fullmatch(r"tarantula_[a-z0-9]{3,16}_", P) or P in ("tarantula_lab_", "tarantula_vfy_", "tarantula_ond00_"):
    raise SystemExit(f"prefixo do laboratorio invalido: {P!r}")
NET, POD, INFRA = P + "net", P + "pod", P + "infra"
PG, NATS, SRV, CLIENT, NTS, AGENT = P + "pg", P + "nats", P + "server", P + "client", P + "nts", P + "agent"
VOLS = {"pg": P + "pgdata", "nats": P + "natsdata", "srv": P + "srv", "agent": P + "agentstate", "root": P + "pkiroot", "agent2": P + "agent2etc"}
IMG = f"localhost/{P}node:1"
IMG_PG, IMG_NATS = "docker.io/library/postgres:18.6", "docker.io/library/nats:2.15.1"
IMG_SIM = "localhost/tarantula-sim-debian:1"
IMG_RUST = "docker.io/library/rust:1.97.1-bookworm"  # so para o openssl (CLI) que gera a CA/certificados de teste
SIM_NET = "tarantula-sim-net"
SERVER_NAME, NTS_NAME = "server.e2elab.test", "nts.e2elab.test"
NTP_PORT = 12300
MODELO_ESCRITA = "lab.write-ios.ssh"  # o modelo de laboratorio de LAB2 como esta (TFIX 2: a captura da versao entra no fluxo de coleta)
ORIGIN_URL = "https://tarantula.e2elab.test"  # URL publica da instancia (Origin do terminal)

E_EXEC, E_FALHA, E_IMPED, E_NAOEX = "EXECUTADO", "FALHOU", "IMPEDIDO", "NAO EXECUTADO"


# ------------------------------------------------------------------------------------------------------------------
# Protecao de nomes: so mexemos no que e nosso
# ------------------------------------------------------------------------------------------------------------------
def so_nosso(nome: str) -> str:
    """Todo `podman ... rm/stop/volume rm/network rm` passa por aqui: recusa nome fora do prefixo do laboratorio."""
    if not nome.startswith(P):
        raise SystemExit(f"recusado: '{nome}' nao tem o prefixo {P} (nunca tocar recurso de outro projeto)")
    return nome


def pm(*args, entrada: bytes | str | None = None, check=True, timeout=600, texto=True):
    """Roda `podman`; devolve CompletedProcess. Nunca imprime a entrada (pode ter segredo)."""
    dados = entrada.encode() if isinstance(entrada, str) else entrada
    r = subprocess.run(["podman", *map(str, args)], input=dados, capture_output=True, timeout=timeout)
    if texto:
        r.stdout = r.stdout.decode("utf-8", "replace")
        r.stderr = r.stderr.decode("utf-8", "replace")
    if check and r.returncode != 0:
        err = r.stderr if texto else r.stderr.decode("utf-8", "replace")
        raise RuntimeError(f"podman {' '.join(map(str, args[:3]))} falhou ({r.returncode}): {err.strip()[:400]}")
    return r


def existe(tipo: str, nome: str) -> bool:
    return pm(tipo, "exists", nome, check=False).returncode == 0


# ------------------------------------------------------------------------------------------------------------------
# Criptografia de laboratorio: TOTP, Ed25519 (so a chave publica), fingerprint SSH
# ------------------------------------------------------------------------------------------------------------------
def totp(b32: str, em: float | None = None) -> str:
    """RFC 6238 (HMAC-SHA1, 30 s, 6 digitos): parametros do SERVER."""
    key = base64.b32decode(b32)
    d = hmac.new(key, struct.pack(">Q", int((time.time() if em is None else em) // 30)), hashlib.sha1).digest()
    o = d[-1] & 0x0F
    return f"{(struct.unpack('>I', d[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


_Q = 2**255 - 19
_D = -121665 * pow(121666, -1, _Q) % _Q


def _soma(a, b):
    (x1, y1), (x2, y2) = a, b
    k = _D * x1 * x2 * y1 * y2 % _Q
    return ((x1 * y2 + x2 * y1) * pow(1 + k, -1, _Q) % _Q, (y1 * y2 + x1 * x2) * pow(1 - k, -1, _Q) % _Q)


def ed25519_publica(semente: bytes) -> bytes:
    """Chave publica Ed25519 (RFC 8032 5.1.5) da semente de 32 bytes: o AGENT precisa da publica (`package_signing_key`)."""
    by = 4 * pow(5, -1, _Q) % _Q
    x2 = (by * by - 1) * pow(_D * by * by + 1, -1, _Q) % _Q
    bx = pow(x2, (_Q + 3) // 8, _Q)
    if (bx * bx - x2) % _Q:
        bx = bx * pow(2, (_Q - 1) // 4, _Q) % _Q
    if bx % 2:
        bx = _Q - bx
    a = int.from_bytes(hashlib.sha512(semente).digest()[:32], "little")
    a = (a & ((1 << 254) - 8)) | (1 << 254)
    r, p = (0, 1), (bx, by)
    while a:
        if a & 1:
            r = _soma(r, p)
        p, a = _soma(p, p), a >> 1
    return (r[1] | ((r[0] & 1) << 255)).to_bytes(32, "little")


def fingerprint_ssh(linha_pub: str) -> tuple[str, str]:
    """(algoritmo, `SHA256:...`) de uma linha de chave publica do OpenSSH."""
    algo, blob = linha_pub.split()[:2]
    return algo, "SHA256:" + base64.b64encode(hashlib.sha256(base64.b64decode(blob)).digest()).decode().rstrip("=")


def tar_modos(entradas: dict[str, tuple[bytes | None, int]]) -> bytes:
    """tar em memoria com modos explicitos (o bind de Windows nao preserva modo; o AGENT/SERVER exigem 0600/0700).
    `None` no conteudo = diretorio."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for caminho, (dados, modo) in sorted(entradas.items()):
            info = tarfile.TarInfo(caminho)
            info.mode, info.mtime, info.uid, info.gid = modo, int(time.time()), 0, 0
            if dados is None:
                info.type = tarfile.DIRTYPE
                tar.addfile(info)
            else:
                info.size = len(dados)
                tar.addfile(info, io.BytesIO(dados))
    return buf.getvalue()


# ------------------------------------------------------------------------------------------------------------------
# Estado local (segredos descartaveis) e saida
# ------------------------------------------------------------------------------------------------------------------
def carregar() -> dict:
    f = LOCAL / "state.json"
    return json.loads(f.read_text(encoding="utf-8")) if f.exists() else {}


def salvar(st: dict) -> None:
    LOCAL.mkdir(parents=True, exist_ok=True)
    (LOCAL / "state.json").write_text(json.dumps(st, indent=1), encoding="utf-8")


def msg(texto: str) -> None:
    print(texto, flush=True)


def put_volume(volume: str, entradas: dict[str, tuple[bytes | None, int]]) -> None:
    """Escreve arquivos num volume NOSSO, com os modos pedidos, por um contêiner de uso unico."""
    pm("run", "--rm", "-i", "--pull=never", "--network", "none", "-v", f"{so_nosso(volume)}:/dst", "--entrypoint", "tar", IMG,
       "-x", "-C", "/dst", entrada=tar_modos(entradas), texto=False)


def ler_volume(volume: str, caminho: str) -> bytes:
    r = pm("run", "--rm", "--pull=never", "--network", "none", "-v", f"{so_nosso(volume)}:/src:ro", "--entrypoint", "cat", IMG,
           f"/src/{caminho}", texto=False)
    return r.stdout


def ip_do_pod() -> str:
    r = pm("inspect", INFRA, "--format", '{{(index .NetworkSettings.Networks "' + NET + '").IPAddress}}')
    ip = r.stdout.strip()
    if not ip:
        raise RuntimeError("pod sem IP (infra nao iniciou)")
    return ip


def ip_persona(nome: str) -> str:
    """IP de uma persona do laboratorio de simuladores na rede interna dela (so leitura)."""
    r = pm("inspect", nome, "--format", '{{(index .NetworkSettings.Networks "' + SIM_NET + '").IPAddress}}')
    return r.stdout.strip()


def segredo_persona(persona: str) -> dict:
    """KEY=VALUE de `.local/lab-sim/sim/<persona>/secret.env` (so leitura; nunca impresso)."""
    saida = {}
    for linha in (SIM / persona / "secret.env").read_text(encoding="utf-8").splitlines():
        if "=" in linha and not linha.startswith("#"):
            k, v = linha.split("=", 1)
            saida[k.strip()] = v.strip().strip("'\"")
    return saida


def esperar(fn, quanto: int, que: str, passo: float = 1.0):
    """Repete `fn` ate devolver verdadeiro; falha com o motivo da ultima excecao."""
    fim = time.time() + quanto
    ultimo = None
    while time.time() < fim:
        try:
            r = fn()
            if r:
                return r
        except Exception as e:  # noqa: BLE001 - laboratorio: so tenta de novo
            ultimo = e
        time.sleep(passo)
    raise RuntimeError(f"tempo esgotado esperando {que}" + (f" ({str(ultimo)[:200]})" if ultimo else ""))
