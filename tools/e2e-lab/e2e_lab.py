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
    python -X utf8 tools/e2e-lab/e2e_lab.py down [--purge] # remove contêineres, pod, rede, volumes e .local/e2elab
    python -X utf8 tools/e2e-lab/e2e_lab.py selftest       # verificacoes sem contêiner
Pre-requisito: laboratorio de personas no ar (`python -X utf8 -B docs/desenvolvimento/lab-sim/lab_sim.py up`).
Codigo de saida: 0 sem falha, 1 algum cenario FALHOU, 2 uso/ambiente. IMPEDIDO e NAO EXECUTADO nao sao "ok".
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from lab_core import (AGENT, CLIENT, LOCAL, NATS, NET, NTS, P, PG, POD, RAIZ, SRV, VOLS, carregar, existe, msg, pm,  # noqa: E402
                      salvar, so_nosso)
from lab_agent import aguardar_online, iniciar, preparar_e_inscrever  # noqa: E402
from lab_infra import novo_estado, subir_infra  # noqa: E402
from lab_seed import semear_ativos, semear_base  # noqa: E402

CONTAINERS = [AGENT, CLIENT, NTS, SRV, NATS, PG]


def cmd_build(_args) -> int:
    return subprocess.run([sys.executable, "-X", "utf8", str(Path(__file__).resolve().parent / "build_linux.py")]).returncode


def cmd_up(_args) -> int:
    LOCAL.mkdir(parents=True, exist_ok=True)
    st = carregar() or novo_estado()
    salvar(st)
    subir_infra(st)
    if not st.get("seed"):
        semear_base(st)
        preparar_e_inscrever(st)
    iniciar(st)
    aguardar_online(st)
    if not st["seed"].get("ativos"):
        semear_ativos(st)
    salvar(st)
    msg("laboratorio no ar: SERVER, PostgreSQL, NATS, NTS e AGENT online; ativos apontam para as personas")
    return 0


def cmd_run(args) -> int:
    import json
    import traceback

    from lab_core import E_EXEC, E_FALHA
    from lab_scen import Cenario
    from lab_scen2 import cenario2
    from lab_scen import cenario1

    st = carregar()
    if not st.get("seed", {}).get("ativos"):
        print("laboratorio nao esta no ar: rode `up` antes", file=sys.stderr)
        return 2
    todos = {1: cenario1, 2: cenario2}
    import lab_scen3
    import lab_scen5
    todos.update({3: lab_scen3.cenario3, 4: lab_scen3.cenario4, 5: lab_scen5.cenario5})
    quais = [int(x) for x in args.cenarios.split(",")] if args.cenarios else sorted(todos)
    resultados = []
    for n in quais:
        msg(f"=== cenario {n} ===")
        try:
            r = todos[n](st)
        except Exception as e:  # noqa: BLE001 - cenario que quebra e FALHOU, com a causa
            import lab_scen
            r = lab_scen.RECENTE[-1] if lab_scen.RECENTE and lab_scen.RECENTE[-1].n == n else Cenario(n, f"cenario {n}", E_FALHA)
            r.estado = E_FALHA
            r.v("observacao", "execucao do cenario ate o fim", False, f"{type(e).__name__}: {str(e)[:300]}")
            traceback.print_exc()
        resultados.append(r)
        for v in r.verificacoes:
            msg(f"  [{'ok ' if v.passou else 'FALHOU'}] ({v.tipo}) {v.nome}")
            msg(f"        evidencia: {v.evidencia}")
        for nota in r.notas:
            msg(f"  nota: {nota}")
        msg(f"  => cenario {n}: {r.estado}")
    (LOCAL / "resultado.json").write_text(json.dumps([{"n": r.n, "titulo": r.titulo, "estado": r.estado, "impedimento": r.impedimento,
        "verificacoes": [vars(v) for v in r.verificacoes], "notas": r.notas} for r in resultados], indent=1, ensure_ascii=False), encoding="utf-8")
    msg("RESUMO: " + "; ".join(f"cenario {r.n} {r.estado} ({sum(v.passou for v in r.verificacoes)}/{len(r.verificacoes)})" for r in resultados))
    return 1 if any(r.estado == E_FALHA for r in resultados) else 0


def cmd_selftest(_args) -> int:
    """Verificacoes sem contêiner: criptografia de laboratorio contra vetores publicos, protecao de nomes, modos de arquivo, quadros WebSocket,
    semantica do relatorio e configuracao do AGENT. Cada verificacao tem controle negativo (a que tem de FALHAR falha)."""
    import base64
    import importlib.util
    import io
    import json
    import tarfile

    import lab_agent
    import lab_core as core
    import lab_infra
    import lab_seed
    from lab_scen import Cenario

    falhas = []

    def conferir(nome, condicao):
        print(f"[{'ok ' if condicao else 'FALHOU'}] {nome}")
        if not condicao:
            falhas.append(nome)

    # RFC 8032 5.1.5, teste 1 (semente -> publica) e controle negativo
    semente = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    esperada = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    conferir("Ed25519: chave publica do vetor 1 da RFC 8032", core.ed25519_publica(semente).hex() == esperada)
    conferir("Ed25519 (negativo): outra semente NAO da a mesma publica", core.ed25519_publica(bytes(32)).hex() != esperada)
    # RFC 6238 apendice B (SHA-1, 59 s): 94287082 -> 6 digitos 287082
    seg = base64.b32encode(b"12345678901234567890").decode()
    conferir("TOTP: vetor da RFC 6238 (t=59)", core.totp(seg, 59) == "287082")
    conferir("TOTP (negativo): outro passo, outro codigo", core.totp(seg, 89) != core.totp(seg, 59))
    # fingerprint SSH
    blob = base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519" + bytes(range(36))).decode()
    algo, fp = core.fingerprint_ssh(f"ssh-ed25519 {blob} comentario")
    conferir("fingerprint SSH: `SHA256:` + 43 caracteres base64 sem preenchimento",
             algo == "ssh-ed25519" and fp.startswith("SHA256:") and len(fp) == 50 and "=" not in fp)
    # protecao de nomes
    conferir("so_nosso aceita o prefixo do laboratorio", core.so_nosso(core.P + "x") == core.P + "x")
    for estranho in ("tarantula_lab", "tarantula-ond01-visual-postgres", "tarantula-linux-target", "tarantula_vfy_pg", "tarantula-sim-net"):
        try:
            core.so_nosso(estranho)
            conferir(f"so_nosso (negativo) recusa '{estranho}'", False)
        except SystemExit:
            conferir(f"so_nosso (negativo) recusa '{estranho}'", True)
    # prefixo por trilha: aceita o proprio e RECUSA o de outro projeto ou fora do formato (o import do modulo sai com erro)
    for pref, deve_aceitar in (("tarantula_ace34_", True), ("tarantula_lab_", False), ("tarantula_vfy_", False), ("e2elab_", False), ("tarantula_x_", False)):
        r = subprocess.run([sys.executable, "-X", "utf8", "-c", "import lab_core"], cwd=str(Path(__file__).resolve().parent), capture_output=True,
                           env={**os.environ, "TARANTULA_E2ELAB_PREFIX": pref})
        conferir(f"prefixo do laboratorio {pref!r}: {'aceito' if deve_aceitar else '(negativo) recusado'}", (r.returncode == 0) == deve_aceitar)
    # tar com modos
    dados = core.tar_modos({"d": (None, 0o700), "d/seg": (b"x", 0o600)})
    with tarfile.open(fileobj=io.BytesIO(dados)) as tar:
        modos = {m.name: (m.mode, m.isdir()) for m in tar.getmembers()}
    conferir("tar_modos preserva 0700 no diretorio e 0600 no arquivo", modos == {"d": (0o700, True), "d/seg": (0o600, False)})
    # quadros WebSocket (RFC 6455): mascarado do cliente e nao mascarado do servidor
    spec = importlib.util.spec_from_file_location("ws_client", Path(__file__).resolve().parent / "ws_client.py")
    ws = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ws)
    carga = b'{"t":"ack","bytes":3}'
    f = ws.frame(1, carga)
    conferir("WebSocket: quadro do cliente tem o bit de mascara e a carga mascarada", f[1] & 0x80 == 0x80 and carga not in f)
    w = ws.Wire(None)
    w.buf = bytes([0x81, len(carga)]) + carga + bytes([0x82, 126, 1, 0]) + bytes(256)
    conferir("WebSocket: le dois quadros do servidor (curto e de 256 bytes)", w.parse() == (1, carga) and w.parse() == (2, bytes(256)) and w.parse() is None)
    # relatorio
    c = Cenario(9, "x")
    conferir("relatorio (negativo): cenario sem verificacao NAO e ok", not c.ok)
    c.v("positivo", "a", True, "e")
    conferir("relatorio: tudo passou => ok", c.ok)
    c.v("negativo", "b", False, "e")
    conferir("relatorio (negativo): uma falha => nao ok", not c.ok)
    # estado e configuracao
    st = lab_infra.novo_estado()
    chaves = list(st["keys"].values())
    conferir("chaves da instalacao: 6 valores de 64 hex DIFERENTES entre si (o SERVER recusa repetida)",
             len(set(chaves)) == 6 and all(len(k) == 64 for k in chaves))
    st["seed"] = {"org": "org-teste"}
    toml = lab_agent.agent_toml(st)
    pub = core.ed25519_publica(bytes.fromhex(st["keys"]["package_signing"])).hex()
    conferir("agent.toml: chave PUBLICA de assinatura (nao a semente), organizacao e NTS do laboratorio",
             f'package_signing_key = "{pub}"' in toml and st["keys"]["package_signing"] not in toml and 'id = "org-teste"' in toml
             and core.NTS_NAME in toml)
    env = lab_infra.env_servidor({**st, "blocklist_pub": "ab" * 32})
    conferir("ambiente do SERVER: REST so em loopback e canal de AGENTs fora dele",
             env["TARANTULA_SERVER_BIND"].startswith("127.0.0.1:") and env["TARANTULA_AGENT_BIND"].startswith("0.0.0.0:"))
    m = json.loads(lab_seed.MODELOS[core.MODELO_ESCRITA].read_text(encoding="utf-8"))
    fonte, _, captura = m["facts"]["firmware"]["from"].partition(".")
    fluxo = m["flows"][fonte]
    conferir("modelo de escrita (arquivo de LAB2): o fato `firmware` vem de uma captura de um fluxo `config.collect` (o SERVER so coleta esse)",
             m["id"] == core.MODELO_ESCRITA and fluxo["capability"] == "config.collect"
             and any(p["op"] == "capture" and p["name"] == captura for p in fluxo["steps"]) and "actions" in m)
    conferir("modelo de escrita: `captures[0]` do fluxo de coleta e a configuracao (o teste de escrita do AGENT compara essa)",
             next(p["name"] for p in m["flows"]["running_config"]["steps"] if p["op"] == "capture") == "config")
    print(f"selftest: {'FALHOU em ' + str(len(falhas)) + ' verificacao(oes)' if falhas else 'todas as verificacoes passaram'}")
    return 1 if falhas else 0


def cmd_down(args) -> int:
    """Remove SO o que tem o prefixo do laboratorio. Cada remocao passa por `so_nosso`."""
    for c in CONTAINERS:
        if existe("container", c):
            pm("rm", "-f", "-t", "2", so_nosso(c), check=False)
    for c in pm("ps", "-a", "--format", "{{.Names}}", "--filter", f"name={P}", check=False).stdout.split():
        if c.startswith(P):
            pm("rm", "-f", "-t", "2", c, check=False)
    if existe("pod", POD):
        pm("pod", "rm", "-f", so_nosso(POD), check=False)
    if existe("network", NET):
        pm("network", "rm", "-f", so_nosso(NET), check=False)
    for v in list(VOLS.values()) + ([P + "target"] if args.purge else []):
        if existe("volume", v):
            pm("volume", "rm", "-f", so_nosso(v), check=False)
    alvo = os.environ.get("TARANTULA_E2ELAB_TARGET_VOLUME", P + "target")
    if args.purge and alvo.startswith(P) and existe("volume", alvo):
        pm("volume", "rm", "-f", so_nosso(alvo), check=False)
    if LOCAL.exists():
        for filho in LOCAL.iterdir():
            if filho.name == "bin" and not args.purge:
                continue
            shutil.rmtree(filho, ignore_errors=True) if filho.is_dir() else filho.unlink()
    msg("down: contêineres, pod, rede, volumes e .local/e2elab removidos" + (" (inclui binarios e cache de compilacao)" if args.purge else ""))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("build").set_defaults(fn=cmd_build)
    sub.add_parser("up").set_defaults(fn=cmd_up)
    sub.add_parser("selftest").set_defaults(fn=cmd_selftest)
    p = sub.add_parser("run")
    p.add_argument("--cenarios", default="")
    p.set_defaults(fn=cmd_run)
    p = sub.add_parser("down")
    p.add_argument("--purge", action="store_true")
    p.set_defaults(fn=cmd_down)
    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
