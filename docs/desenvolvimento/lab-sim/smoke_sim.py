"""Teste de fumaça das personas de equipamento (roadmap §4.2 L3; DEC-113/DEC-126). Só biblioteca padrão.

Prova, contra os contêineres de `lab_sim.py up` (somente 127.0.0.1 no host):
  SSH   cisco-ios (modern e legacy), fortios, junos (chave pública), mikrotik, aruba-aoscx, aruba-os-switch (legacy),
        huawei-vrp: conexão, autenticação ok e errada, sessão completa com saída comparada byte a byte com a fixture
        (paginação, erro de comando, enable, system-view), e negociação legada (cliente só com algoritmos antigos).
  Telnet cisco-ios, aruba-os-switch, huawei-vrp (só com --telnet): negociação IAC mínima, login ok e errado, mesma sessão.
  REST  fortios (token Bearer) e aoscx (login por cookie): TLS com a PKI de teste, credencial ok/errada, rotas,
        redirecionamento não seguido, resposta grande, JSON profundo, 404 e 405 (fortios).
  SNMP  v2c (host, BER próprio) e v3 authPriv SHA/AES (cliente snmpget dentro da rede interna) para snmp, snmp-aruba
        e snmp-huawei; sysObjectID/sysDescr de cada família.
  Falhas toxiproxy: latência e corte no SSH cisco-ios (via `lab_sim.py fault`).
  Isolamento: portas publicadas só em 127.0.0.1 e recusa em IP de rede local.

Saída 0 somente se nenhuma verificação FAIL. Verificações não executadas aparecem como NAO_EXECUTADO com motivo.
`--json` imprime o relatório em JSON (usado por run_evidence.py). Nenhum segredo é impresso.
"""
import argparse
import contextlib
import hashlib
import http.client
import io
import json
import socket
import ssl
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import lab_sim  # noqa: E402  (constantes e funções de porta; sem efeitos colaterais na importação)
sys.path.insert(0, str(HERE / "clientes"))
import snmp_v2c_probe as probe  # noqa: E402  (BER do cliente; mesmo código do contêiner)

HOST = "127.0.0.1"
SIM = lab_sim.SIM_SECRETS
PKI = lab_sim.PKI
FIX = lab_sim.FIXTURES
IMAGE = lab_sim.SIM_IMAGE
NET = lab_sim.NET
RESULTS: list[dict] = []
FIXTURE_HASHES: dict[str, str] = {}
QUIET = False

SSH_BASE = ("-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10 "
            "-o LogLevel=ERROR -o NumberOfPasswordPrompts=1")
SSH_PASSWORD = SSH_BASE + " -o PubkeyAuthentication=no -o PreferredAuthentications=password"
SSH_LEGACY_ALGS = ("-o KexAlgorithms=+diffie-hellman-group1-sha1,diffie-hellman-group14-sha1 "
                   "-o Ciphers=+aes128-cbc,3des-cbc -o MACs=+hmac-sha1 "
                   "-o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa")
SSH_LEGACY_ONLY = SSH_PASSWORD + (" -o KexAlgorithms=diffie-hellman-group1-sha1 -o Ciphers=aes128-cbc "
                                  "-o MACs=hmac-sha1 -o HostKeyAlgorithms=ssh-rsa -o PubkeyAcceptedAlgorithms=ssh-rsa")


def check(group: str, name: str, ok: bool, detail: str = "") -> bool:
    RESULTS.append({"grupo": group, "nome": name, "status": "PASS" if ok else "FAIL", "detalhe": detail})
    if not QUIET:
        print(f"{'PASS' if ok else 'FAIL'} [{group}] {name}" + (f" -- {detail}" if detail else ""))
    return ok


def skip(group: str, name: str, reason: str) -> None:
    RESULTS.append({"grupo": group, "nome": name, "status": "NAO_EXECUTADO", "detalhe": reason})
    if not QUIET:
        print(f"NAO_EXECUTADO [{group}] {name} -- {reason}")


def fixture(path: str) -> str:
    """Lê a fixture do host e registra o hash (a saída esperada é exatamente este conteúdo).
    Fim de linha normalizado para LF: o motor lê o arquivo com normalização dentro do contêiner, e a cópia de
    trabalho no Windows pode ter CRLF (core.autocrlf em arquivos .txt/.rsc, sem regra no .gitattributes).
    O hash é calculado sobre esse texto normalizado, então não depende do checkout."""
    text = (FIX / path).read_bytes().decode("utf-8").replace("\r\n", "\n")
    FIXTURE_HASHES[path] = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return text


def secret(short: str) -> dict:
    values = {}
    for line in (SIM / short / "secret.env").read_text(encoding="utf-8").splitlines():
        if "=" in line:
            key, _, value = line.partition("=")
            values[key.strip()] = value.strip()
    return values


def paged(text: str, size: int, more: str) -> tuple[str, int]:
    """Saída esperada com marcadores de paginação: um por página cheia, SEM fim de linha, seguido do apagamento (CR, espaços,
    CR); cada um consome uma tecla (aqui, uma linha vazia = Enter, o primeiro caractere)."""
    out, markers = [], 0
    for idx, line in enumerate(text.splitlines(keepends=True)):
        if size and idx and idx % size == 0:
            out.append(more + "\r" + " " * len(more) + "\r")
            markers += 1
        out.append(line)
    return "".join(out), markers


def caret(prompt: str) -> str:
    return " " * len(prompt) + "^\n% Invalid input detected at '^' marker.\n"


def run_client(script: str, stdin: str = "", timeout: int = 120) -> tuple[int, str, str]:
    """Roda um script POSIX dentro de um contêiner cliente na rede interna (sem rede externa)."""
    args = ["podman", "run", "--rm", "-i", "--pull=never", "--network", NET,
            "-v", f"{SIM.as_posix()}:/run/tsim:ro", "-v", f"{(HERE / 'clientes').as_posix()}:/clientes:ro",
            "--entrypoint", "/bin/sh", IMAGE, "-c", script]
    result = subprocess.run(args, input=stdin.encode("utf-8"), capture_output=True, timeout=timeout)
    return result.returncode, result.stdout.decode("utf-8", "replace"), result.stderr.decode("utf-8", "replace")


def ssh_password_script(short: str, target: str, options: str, verbose: bool = False,
                        password: str | None = None) -> str:
    """Cliente com senha via SSH_ASKPASS (sem TTY). `password` substitui a senha do segredo (teste negativo)."""
    v = " -v" if verbose else ""
    override = f"TSIM_PASSWORD={password}; " if password else ""
    return ("set -eu; . /run/tsim/%s/secret.env; %sexport TSIM_PASSWORD; "
            "printf '#!/bin/sh\\necho \"$TSIM_PASSWORD\"\\n' > /tmp/ap; chmod 700 /tmp/ap; "
            "export SSH_ASKPASS=/tmp/ap SSH_ASKPASS_REQUIRE=force; "
            "exec ssh -T%s %s %s") % (short, override, v, options, target)


def ssh_key_script(target: str, options: str) -> str:
    return ("set -eu; install -m 600 /run/tsim/clients/id_ed25519 /tmp/id; "
            "exec ssh -T -i /tmp/id -o IdentitiesOnly=yes -o PasswordAuthentication=no %s %s") % (options, target)


def run_session(script: str, steps: list[tuple[str, str, str, list[str]]]) -> tuple[int, str, str, str]:
    """steps: (prompt_antes, comando, saida_esperada, entradas_extras). Compara a transcrição inteira."""
    stdin_lines, expected = [], []
    for prompt, command, output, extras in steps:
        stdin_lines.append(command)
        stdin_lines.extend(extras)
        expected.append(prompt + output)
    rc, out, err = run_client(script, "\n".join(stdin_lines) + "\n")
    return rc, out, "".join(expected), err


def cisco_steps(prompt_user: str, prompt_priv: str, enable_pw: str, show_version: str, interfaces: str,
                running: str) -> list[tuple[str, str, str, list[str]]]:
    if_text, if_more = paged(interfaces, 24, "--More--")
    return [
        (prompt_user, "show version", show_version, []),
        (prompt_user, "terminal length 24", "", []),
        (prompt_user, "show interfaces", if_text, [""] * if_more),
        (prompt_user, "show running-config", caret(prompt_user), []),
        (prompt_user, "enable", "Password: ", [enable_pw]),
        (prompt_priv, "terminal length 0", "", []),
        (prompt_priv, "show running-config", running, []),
        (prompt_priv, "foo bar", caret(prompt_priv), []),
        (prompt_priv, "exit", "", []),
    ]


def test_ssh_cisco(short: str, legacy: bool) -> None:
    group = f"ssh:{short}"
    sec = secret(short)
    fx = "cisco-ios/"
    sv, iface, rc_text = fixture(fx + "show-version.txt"), fixture(fx + "show-interfaces.txt"), fixture(fx + "running-config.txt")
    target = f"tarantula-sim-{short}"
    p_user, p_priv = "SIM-IOS-01> ", "SIM-IOS-01# "
    options = SSH_PASSWORD + (" " + SSH_LEGACY_ALGS if legacy else "")
    rc, _, err = run_client(ssh_password_script(short, f"tsim@{target}", options, password="senha-errada-x"), "exit\n")
    check(group, "senha errada é recusada (Permission denied)", rc != 0 and "Permission denied" in err,
          f"código {rc}")
    rc, out, expected, err = run_session(ssh_password_script(short, f"tsim@{target}", options),
                                         cisco_steps(p_user, p_priv, sec["TSIM_ENABLE_PASSWORD"], sv, iface, rc_text))
    check(group, "login por senha e sessão completa (transcrição exata)", out == expected,
          f"código {rc}; {len(out)} de {len(expected)} caracteres; hash {hashlib.sha256(out.encode()).hexdigest()[:12]}")
    check(group, "sessão encerra com código 0 após exit", rc == 0, f"código {rc}")
    check(group, "saída paginada: marcador --More-- presente no show interfaces",
          "--More--" in out, "marcador consumido por linha vazia")
    if legacy:
        rc, _, err = run_client(ssh_password_script(short, f"tsim@{target}", SSH_LEGACY_ONLY), "exit\n")
        check(group, "cliente só com algoritmos antigos conecta (perfil legado)", rc == 0, f"código {rc}")
        rc, _, err = run_client(ssh_password_script("ssh-cisco-ios", "tsim@tarantula-sim-ssh-cisco-ios",
                                                    SSH_LEGACY_ONLY), "exit\n")
        check(group, "cliente só com algoritmos antigos NÃO conecta ao perfil moderno",
              rc != 0, f"código {rc}")
        # Negociação real com o cliente só-legado (ssh -v): registra os algoritmos efetivamente escolhidos.
        rc, _, err = run_client(ssh_password_script(short, f"tsim@{target}", SSH_LEGACY_ONLY, verbose=True), "exit\n")
        negotiated = [line.split("debug1: ", 1)[1] for line in err.splitlines()
                      if line.startswith("debug1: kex:") and any(w in line for w in ("algorithm", "cipher", "mac"))]
        META["algoritmos_negociados_legado"] = negotiated


def test_ssh_other(short: str, persona: str, target_prompt: str, steps_builder, legacy: bool = False) -> None:
    group = f"ssh:{short}"
    target = f"tarantula-sim-{short}"
    options = SSH_PASSWORD + (" " + SSH_LEGACY_ALGS if legacy else "")
    if persona == "junos":
        rc, out, expected, err = run_session(ssh_key_script(f"tsim@{target}", SSH_BASE),
                                             steps_builder(target_prompt))
        check(group, "autenticação por chave pública e sessão completa (transcrição exata)", out == expected,
              f"código {rc}; {len(out)} caracteres")
        rc, _, err = run_client(ssh_password_script(short, f"tsim@{target}", SSH_PASSWORD), "exit\n")
        check(group, "senha é recusada no perfil de chave pública", rc != 0 and "Permission denied" in err,
              f"código {rc}")
        return
    rc, _, err = run_client(ssh_password_script(short, f"tsim@{target}", options, password="senha-errada-x"),
                            "exit\n")
    check(group, "senha errada é recusada", rc != 0 and "Permission denied" in err, f"código {rc}")
    rc, out, expected, err = run_session(ssh_password_script(short, f"tsim@{target}", options),
                                         steps_builder(target_prompt))
    check(group, "login por senha e sessão completa (transcrição exata)", out == expected,
          f"código {rc}; {len(out)} caracteres; hash {hashlib.sha256(out.encode()).hexdigest()[:12]}")
    if legacy:  # perfil legado: aceita cliente só-legado e recusa o mesmo cliente no perfil moderno
        rc, _, err = run_client(ssh_password_script(short, f"tsim@{target}", SSH_LEGACY_ONLY), "exit\n")
        check(group, "cliente só com algoritmos antigos conecta (perfil legado)", rc == 0, f"código {rc}")
        rc, _, err = run_client(ssh_password_script("ssh-aruba-aoscx", "tsim@tarantula-sim-ssh-aruba-aoscx",
                                                    SSH_LEGACY_ONLY), "exit\n")
        check(group, "cliente só com algoritmos antigos NÃO conecta ao perfil moderno (aruba-aoscx)",
              rc != 0, f"código {rc}")


def fortios_steps(prompt: str) -> list[tuple[str, str, str, list[str]]]:
    status = fixture("fortios/system-status.txt")
    full, more = paged(fixture("fortios/full-configuration.txt"), 24, "--More--")
    return [
        (prompt, "get system status", status, []),
        (prompt, "show full-configuration", full, [""] * more),
        (prompt, "foo", "Unknown action 0\n", []),
        (prompt, "exit", "", []),
    ]


def junos_steps(prompt: str) -> list[tuple[str, str, str, list[str]]]:
    display, more = paged(fixture("junos/display-set.txt"), 24, "---(more)---")
    return [
        (prompt, "show version", fixture("junos/show-version.txt"), []),
        (prompt, "show configuration | display set", display, [""] * more),
        (prompt, "foo", "unknown command.\n", []),
        (prompt, "exit", "", []),
    ]


def mikrotik_steps(prompt: str) -> list[tuple[str, str, str, list[str]]]:
    return [
        (prompt, "/system resource print", fixture("mikrotik/system-resource.txt"), []),
        (prompt, "/export", fixture("mikrotik/export.rsc"), []),
        (prompt, "/foo", "bad command name /foo (line 1 column 1)\n", []),
        (prompt, "/quit", "", []),
    ]


def aruba_cx_steps(prompt: str) -> list[tuple[str, str, str, list[str]]]:
    """AOS-CX: prompt 'host# ', erro com caret na primeira palavra desconhecida, paginação '--More--'."""
    running, more = paged(fixture("aruba-aoscx/running-config.txt"), 24, "--More--")
    return [
        (prompt, "show version", fixture("aruba-aoscx/show-version.txt"), []),
        (prompt, "show interface brief", fixture("aruba-aoscx/show-interface-brief.txt"), []),
        (prompt, "show lldp neighbor-info", fixture("aruba-aoscx/show-lldp-neighbor-info.txt"), []),
        (prompt, "show running-config", running, [""] * more),
        (prompt, "foo", " " * len(prompt) + "^\n% Invalid input: 'foo'\n", []),
        (prompt, "exit", "", []),
    ]


def aruba_os_steps(prompt: str, secret_short: str) -> list[tuple[str, str, str, list[str]]]:
    """ArubaOS-Switch legado: usuário 'host> ', enable com senha -> 'host# ', paginação '-- MORE --'."""
    priv = prompt.replace("> ", "# ")
    running, more = paged(fixture("aruba-os-switch/running-config.txt"), 24, "-- MORE --")
    return [
        (prompt, "show system", fixture("aruba-os-switch/show-system.txt"), []),
        (prompt, "enable", "Password: ", [secret(secret_short)["TSIM_ENABLE_PASSWORD"]]),
        (priv, "show running-config", running, [""] * more),
        (priv, "foo", "Invalid input: 'foo'\n", []),
        (priv, "exit", "", []),
    ]


def huawei_steps(prompt: str) -> list[tuple[str, str, str, list[str]]]:
    """VRP: visão do usuário '<host>', system-view -> '[host]', paginação '---- More ----', return e quit."""
    cfg = prompt.replace("<", "[").replace(">", "]")
    current, more = paged(fixture("huawei-vrp/current-configuration.txt"), 24, "---- More ----")
    return [
        (prompt, "display version", fixture("huawei-vrp/display-version.txt"), []),
        (prompt, "display interface brief", fixture("huawei-vrp/display-interface-brief.txt"), []),
        (prompt, "display current-configuration", current, [""] * more),
        (prompt, "system-view", "", []),
        (cfg, "foo", "Error: Unrecognized command found at '^' position.\n", []),
        (cfg, "return", "", []),
        (prompt, "quit", "", []),
    ]


def ssh_banner(port: int) -> str:
    with socket.create_connection((HOST, port), timeout=10) as sock:
        return sock.recv(256).decode("utf-8", "replace").strip()


def test_ssh_banner_and_daemon() -> None:
    """Versão do daemon SSH pelo banner (evidência de versão), no host pelo mapeamento de porta."""
    banner = ssh_banner(16230)
    check("ssh:host", "porta 16230 no host responde o banner SSH do OpenSSH 9.2p1 Debian",
          banner.startswith("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u10"), banner)
    META["daemon_ssh"] = banner


def telnet_session(port: int, user: str, password: str, lines: list[str]) -> str:
    with socket.create_connection((HOST, port), timeout=15) as sock:
        payload = "".join(f"{x}\r\n" for x in [user, password] + lines).encode("utf-8")
        sock.sendall(payload)
        data = bytearray()
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data.extend(chunk)
    return bytes(data).decode("utf-8", "replace").replace("\r\n", "\n")


def test_telnet_persona(short: str, port: int, fixture_dir: str, steps) -> None:
    """Roteiro único para qualquer persona Telnet: login ok, transcrição exata e três tentativas erradas."""
    group = f"telnet:{short}"
    sec = secret(short)
    banner = fixture(f"{fixture_dir}/banner.txt")
    stdin_lines = []
    for _, command, _, extras in steps:
        stdin_lines.append(command)
        stdin_lines.extend(extras)
    expected = "".join(prompt + output for prompt, _, output, _ in steps)
    received = telnet_session(port, "tsim", sec["TSIM_PASSWORD"], stdin_lines)
    check(group, "login ok e sessão completa por Telnet (transcrição exata)",
          received == banner + "Username: Password: " + expected, f"{len(received)} caracteres")
    # Duas tentativas extras (usuário, senha) completam as três do login; depois o servidor encerra.
    bad = telnet_session(port, "tsim", "senha-errada-x", ["tsim", "senha-errada-x"] * 2)
    check(group, "senha errada: '% Login invalid' três vezes e encerramento",
          bad.count("% Login invalid") == 3 and "% Bad passwords" in bad, "")


def test_telnet() -> None:
    sec = secret("telnet-cisco-ios")
    sv, iface, rc_text = fixture("cisco-ios/show-version.txt"), fixture("cisco-ios/show-interfaces.txt"), \
        fixture("cisco-ios/running-config.txt")
    steps = cisco_steps("SIM-IOS-01> ", "SIM-IOS-01# ", sec["TSIM_ENABLE_PASSWORD"], sv, iface, rc_text)
    test_telnet_persona("telnet-cisco-ios", 16323, "cisco-ios", steps)


def rest_context(trust_pki: bool) -> ssl.SSLContext:
    if trust_pki:
        return ssl.create_default_context(cafile=str(PKI / "root-ca.crt"))
    return ssl.create_default_context()


def rest_get(path: str, token: str | None, context, read_limit: int | None = None):
    conn = http.client.HTTPSConnection(HOST, 16443, context=context, timeout=30)
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    conn.request("GET", path, headers=headers)
    resp = conn.getresponse()
    body = resp.read(read_limit) if read_limit else resp.read()
    return resp, body, conn


def test_rest() -> None:
    group = "rest:fortios"
    token = secret("rest-fortios")["TSIM_API_TOKEN"]
    trusted = rest_context(True)
    try:
        resp, body, conn = rest_get("/api/v2/monitor/system/status", token, trusted)
        conn.close()
        check(group, "TLS com a CA de teste (certificado de servidor e IP 127.0.0.1)", resp.status == 200,
              f"HTTP {resp.status}")
        check(group, "GET /api/v2/monitor/system/status com token = fixture (bytes)",
              body == (FIX / "fortios/rest/monitor-system-status.json").read_bytes(), f"{len(body)} bytes")
        resp, body, conn = rest_get("/api/v2/cmdb/system/global", token, trusted)
        conn.close()
        check(group, "GET /api/v2/cmdb/system/global com token = fixture (bytes)",
              resp.status == 200 and body == (FIX / "fortios/rest/cmdb-system-global.json").read_bytes(),
              f"HTTP {resp.status}")
        resp, body, conn = rest_get("/api/v2/monitor/system/status", None, trusted)
        conn.close()
        check(group, "sem token: 401", resp.status == 401, f"HTTP {resp.status}")
        resp, body, conn = rest_get("/api/v2/monitor/system/status", "token-errado-x", trusted)
        conn.close()
        check(group, "token errado: 401", resp.status == 401, f"HTTP {resp.status}")
        resp, body, conn = rest_get("/api/v2/monitor/redirect", token, trusted)
        conn.close()
        location = resp.getheader("Location") or ""
        target = urllib.parse.urlsplit(location).hostname
        check(group, "redirecionamento 302 para outro host (cliente não segue)",
              resp.status == 302 and target not in (None, HOST), f"HTTP {resp.status} -> {target}")
        resp, body, conn = rest_get("/api/v2/monitor/huge", token, trusted, read_limit=1024 * 1024)
        length = resp.getheader("Content-Length")
        conn.close()
        check(group, "resposta enorme: 8 MiB anunciados e transmitidos (lidos 1 MiB e fechado)",
              resp.status == 200 and length is not None and int(length) > 8 * 1024 * 1024 and len(body) == 1024 * 1024,
              f"Content-Length {length}")
        resp, body, conn = rest_get("/api/v2/monitor/deep", token, trusted)
        conn.close()
        check(group, "JSON profundo: 2000 níveis no corpo", resp.status == 200 and body.count(b'{"a":') == 2000,
              f"{len(body)} bytes")
        resp, body, conn = rest_get("/api/v2/rota/inexistente", token, trusted)
        conn.close()
        check(group, "caminho fora das rotas: 404", resp.status == 404, f"HTTP {resp.status}")
        conn = http.client.HTTPSConnection(HOST, 16443, context=trusted, timeout=30)
        conn.request("POST", "/api/v2/monitor/system/status", body=b"{}",
                     headers={"Authorization": f"Bearer {token}"})
        resp = conn.getresponse()
        resp.read()
        conn.close()
        check(group, "método POST: 405 com Allow: GET", resp.status == 405 and resp.getheader("Allow") == "GET",
              f"HTTP {resp.status}")
    except ssl.SSLError as error:
        check(group, "TLS com a CA de teste", False, type(error).__name__)
    try:
        rest_get("/api/v2/monitor/system/status", token, rest_context(False))
        check(group, "sem a CA de teste o certificado é rejeitado", False, "conexão aceita sem confiança")
    except ssl.SSLCertVerificationError as error:
        check(group, "sem a CA de teste o certificado é rejeitado", True, error.reason or "verificação falhou")


AOSCX_PORT = 16444
AOSCX_LOGIN = "/rest/v10.08/login"


def aoscx_call(method: str, path: str, cookie: str | None = None, body: str | None = None,
               context=None) -> tuple:
    """Uma requisição HTTPS à persona AOS-CX; devolve (resposta, corpo)."""
    conn = http.client.HTTPSConnection(HOST, AOSCX_PORT, context=context or rest_context(True), timeout=30)
    headers = {}
    if cookie:
        headers["Cookie"] = cookie
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    conn.request(method, path, body=body, headers=headers)
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp, data


def aoscx_login(user: str, password: str) -> tuple[int, str]:
    """Login por formulário; devolve (status, cookie 'id=...' ou '')."""
    resp, _ = aoscx_call("POST", AOSCX_LOGIN, body=urllib.parse.urlencode({"username": user, "password": password}))
    cookie = (resp.getheader("Set-Cookie") or "").split(";")[0]
    return resp.status, cookie if cookie.startswith("id=") else ""


def test_rest_aoscx() -> None:
    group = "rest:aoscx"
    sec = secret("rest-aoscx")
    fixture("aruba-aoscx/rest/system.json")  # registra o hash
    fixture("aruba-aoscx/rest/system-interfaces.json")
    system_bytes = (FIX / "aruba-aoscx/rest/system.json").read_bytes()  # bytes exatos servidos pela persona
    interfaces_bytes = (FIX / "aruba-aoscx/rest/system-interfaces.json").read_bytes()
    try:
        status, cookie = aoscx_login(sec["TSIM_USER"], sec["TSIM_PASSWORD"])
        check(group, "TLS com a CA de teste e login ok (cookie de sessão 'id')", status == 200 and cookie != "",
              f"HTTP {status}")
        resp, body = aoscx_call("GET", "/rest/v10.08/system", cookie=cookie)
        check(group, "GET /rest/v10.08/system com cookie = fixture (bytes)",
              resp.status == 200 and body == system_bytes, f"HTTP {resp.status}; {len(body)} bytes")
        resp, body = aoscx_call("GET", "/rest/v10.08/system/interfaces", cookie=cookie)
        check(group, "GET /rest/v10.08/system/interfaces com cookie = fixture (bytes)",
              resp.status == 200 and body == interfaces_bytes, f"HTTP {resp.status}")
        resp, _ = aoscx_call("GET", "/rest/v10.08/system")
        check(group, "sem cookie: 401", resp.status == 401, f"HTTP {resp.status}")
        resp, _ = aoscx_call("GET", "/rest/v10.08/system", cookie="id=cookie-inventado-x")
        check(group, "cookie inventado: 401", resp.status == 401, f"HTTP {resp.status}")
        bad_status, bad_cookie = aoscx_login(sec["TSIM_USER"], "senha-errada-x")
        check(group, "senha errada no login: 401 e nenhum cookie", bad_status == 401 and bad_cookie == "",
              f"HTTP {bad_status}")
        resp, _ = aoscx_call("POST", "/rest/v10.08/logout", cookie=cookie, body="")
        check(group, "logout com o cookie: 200", resp.status == 200, f"HTTP {resp.status}")
        resp, _ = aoscx_call("GET", "/rest/v10.08/system", cookie=cookie)
        check(group, "cookie encerrado não autoriza mais: 401", resp.status == 401, f"HTTP {resp.status}")
        _, cookie = aoscx_login(sec["TSIM_USER"], sec["TSIM_PASSWORD"])
        resp, _ = aoscx_call("POST", "/rest/v10.08/system", cookie=cookie, body="{}")
        check(group, "método POST em rota de leitura: 405 com Allow: GET",
              resp.status == 405 and resp.getheader("Allow") == "GET", f"HTTP {resp.status}")
        resp, _ = aoscx_call("GET", "/rest/v10.08/rota/inexistente", cookie=cookie)
        check(group, "caminho fora das rotas: 404", resp.status == 404, f"HTTP {resp.status}")
    except ssl.SSLError as error:
        check(group, "TLS com a CA de teste", False, type(error).__name__)
    try:
        aoscx_call("GET", "/rest/v10.08/system", context=rest_context(False))
        check(group, "sem a CA de teste o certificado é rejeitado", False, "conexão aceita sem confiança")
    except ssl.SSLCertVerificationError as error:
        check(group, "sem a CA de teste o certificado é rejeitado", True, error.reason or "verificação falhou")


def snmp_client_probe(oids: list[str], community: str | None = None, short: str = "snmp-v2c") -> dict:
    """SNMP v2c GET de dentro da rede interna (clientes/snmp_v2c_probe.py); a comunidade fica no contêiner."""
    source = (f"--community {community}" if community is not None
              else f"--community-file /run/tsim/{short}/secret.env")
    command = (f"python3 -I /clientes/snmp_v2c_probe.py --host tarantula-sim-{short} --port 161 "
               f"{source} {' '.join(oids)}")
    rc, out, err = run_client(command, timeout=60)
    return json.loads(out) if out.strip().startswith("{") else {"erro": err.strip()[-200:] or f"código {rc}"}


def snmp_group(fixture_dir: str, mode: str) -> str:
    """Nome do grupo no relatório: 'snmp:v2c' (Cisco, pasta fixtures/snmp) ou 'snmp:aruba:v2c' etc."""
    family = fixture_dir.removeprefix("snmp").strip("-")
    return f"snmp:{family}:{mode}" if family else f"snmp:{mode}"


def test_snmp_v2c(fixture_dir: str = "snmp", short: str = "snmp-v2c", host_port: int = 16161,
                  ifdescr: str = "GigabitEthernet0/0/0", neighbor: str = "SIM-CORE-01") -> None:
    group = snmp_group(fixture_dir, "v2c")
    system = json.loads(fixture(f"{fixture_dir}/system.json"))
    interfaces = json.loads(fixture(f"{fixture_dir}/interfaces.json"))
    lldp = json.loads(fixture(f"{fixture_dir}/lldp.json"))
    community = secret(short)["TSIM_SNMP_COMMUNITY"]
    oids = ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.2.2.1.2.1", "1.0.8802.1.1.2.1.4.1.1.9.0.1.1",
            "1.3.6.1.2.1.1.2.0"]
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.sendto(probe.build_get(community, oids[1:2], 1), (HOST, host_port))
            data, _ = sock.recvfrom(65535)
        values = probe.parse_response(data)
        check(group, f"sysName.0 pelo host (UDP 127.0.0.1:{host_port}) = fixture",
              values.get(oids[1]) == system["sysName"])
    except OSError as error:
        skip(group, f"sysName.0 pelo host (UDP 127.0.0.1:{host_port})",
             f"UDP publicado não alcança o host no WSL ({type(error).__name__}, errno {error.errno}); "
             "observado em 23/10/2026; validado na rede interna abaixo")
    values = snmp_client_probe(oids, short=short)
    check(group, "[rede interna] sysDescr.0 e sysName.0 = fixture (v2c)",
          values.get(oids[0]) == system["sysDescr"] and values.get(oids[1]) == system["sysName"],
          str(values.get("erro", ""))[:120])
    check(group, f"[rede interna] ifDescr.1 = {ifdescr} (ifTable por pass_persist)",
          values.get(oids[2]) == ifdescr and values.get(oids[2]) == interfaces["interfaces"][0]["ifDescr"])
    check(group, f"[rede interna] lldpRemSysName do vizinho = {neighbor} (lldpRemTable)",
          values.get(oids[3]) == neighbor and values.get(oids[3]) == lldp["neighbors"][0]["sysName"])
    check(group, "[rede interna] sysObjectID.0 = fixture (OID)", values.get(oids[4]) == system["sysObjectID"],
          system["sysObjectID"])
    wrong = snmp_client_probe(oids[:1], community="comunidade-errada", short=short)
    check(group, "[rede interna] comunidade errada: sem resposta (descarte silencioso)", "erro" in wrong)


def test_snmp_v3(fixture_dir: str = "snmp", short: str = "snmp-v3", host: str = "tarantula-sim-snmp-v3") -> None:
    group = snmp_group(fixture_dir, "v3")
    sys_name = json.loads(fixture(f"{fixture_dir}/system.json"))["sysName"]
    script = (f'set -eu; . /run/tsim/{short}/secret.env; '
              'snmpget -v3 -l authPriv -u "$TSIM_SNMPV3_USER" -a SHA -A "$TSIM_SNMPV3_AUTH" '
              f'-x AES -X "$TSIM_SNMPV3_PRIV" -t 2 -r 1 -On -m "" udp:{host}:161 1.3.6.1.2.1.1.5.0')
    rc, out, err = run_client(script, timeout=90)
    check(group, "authPriv SHA/AES: sysName.0 = fixture", rc == 0 and sys_name in out, f"código {rc}")
    bad = script.replace('-X "$TSIM_SNMPV3_PRIV"', "-X senha-privada-errada")
    rc, out, err = run_client(bad, timeout=90)
    check(group, "senha de privacidade errada: sem resposta válida", rc != 0 and sys_name not in out,
          f"código {rc}")


def fault_cli(action: str, proxy: str, ms: int = 0) -> None:
    """Chama o comando `lab_sim.py fault` (mesma função da CLI) sem poluir a saída JSON."""
    with contextlib.redirect_stdout(io.StringIO()):
        lab_sim.fault(action, proxy, ms)


def test_fault() -> None:
    group = "falhas:toxiproxy"
    proxy = "tsim-ssh-cisco-ios"  # telnet e REST têm proxies próprios; ver LAB-SIMULADORES.md
    port = lab_sim.PROXIES[proxy][0]
    try:
        started = time.monotonic()
        base = ssh_banner(port)
        base_time = time.monotonic() - started
        check(group, "proxy sem falha repassa o banner SSH", base.startswith("SSH-2.0-"), f"{base_time:.2f} s")
        fault_cli("latency", proxy, 800)
        started = time.monotonic()
        slowed = ssh_banner(port)
        slow_time = time.monotonic() - started
        check(group, "latência de 800 ms atrasa o banner (>= 0,7 s)", slowed.startswith("SSH-2.0-") and slow_time >= 0.7,
              f"{slow_time:.2f} s")
        fault_cli("restore", proxy)
        fault_cli("cut", proxy)
        try:
            cut_ok = ssh_banner(port) == ""
        except OSError:
            cut_ok = True
        check(group, "corte: proxy desabilitado não entrega banner (EOF ou recusa)", cut_ok)
    finally:
        fault_cli("restore", proxy)
    recovered = ssh_banner(port)
    check(group, "restauração: banner volta após restore", recovered.startswith("SSH-2.0-"))


def test_isolation() -> None:
    group = "isolamento"
    for persona in lab_sim.PERSONAS:
        result = subprocess.run(["podman", "port", persona["name"]], capture_output=True, text=True)
        if result.returncode != 0:
            continue
        lines = [line for line in result.stdout.splitlines() if line.strip()]
        ok = bool(lines) and all("127.0.0.1:" in line for line in lines) and "0.0.0.0" not in result.stdout
        check(group, f"{persona['name']}: publicado somente em 127.0.0.1", ok, "; ".join(lines))
    addresses = sorted({info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
                        if not info[4][0].startswith("127.")})
    if not addresses:
        skip(group, "conexão pelo IP de rede local recusada", "host sem endereço IPv4 de rede local")
        return
    probe_ip = addresses[0]
    try:
        with socket.create_connection((probe_ip, 16230), timeout=3):
            connected = True
    except OSError:
        connected = False
    # O IP local não é registrado (evidência versionada não deve conter endereço do host).
    check(group, "IP de rede local do host, porta 16230: não aceita conexão (somente loopback)", not connected)


META: dict = {}


def main(argv=None) -> int:
    global QUIET
    ap = argparse.ArgumentParser(description="Teste de fumaça das personas de equipamento (stdlib).")
    ap.add_argument("--telnet", action="store_true", help="inclui a persona Telnet (subida com up --telnet)")
    ap.add_argument("--json", action="store_true", help="imprime o relatório em JSON (sem texto livre)")
    args = ap.parse_args(argv)
    QUIET = args.json
    steps = [
        ("ssh:banner", test_ssh_banner_and_daemon),
        ("ssh:cisco-ios", lambda: test_ssh_cisco("ssh-cisco-ios", legacy=False)),
        ("ssh:cisco-legacy", lambda: test_ssh_cisco("ssh-cisco-legacy", legacy=True)),
        ("ssh:fortios", lambda: test_ssh_other("ssh-fortios", "fortios", "SIM-FGT-01 # ", fortios_steps)),
        ("ssh:junos", lambda: test_ssh_other("ssh-junos", "junos", "tsim@SIM-JNPR-01> ", junos_steps)),
        ("ssh:mikrotik", lambda: test_ssh_other("ssh-mikrotik", "mikrotik", "[tsim@SIM-MT-01] > ", mikrotik_steps)),
        ("ssh:aruba-aoscx", lambda: test_ssh_other("ssh-aruba-aoscx", "aoscx", "SIM-CX-01# ", aruba_cx_steps)),
        ("ssh:aruba-os-switch", lambda: test_ssh_other(
            "ssh-aruba-os-switch", "procurve", "SIM-ASW-01> ",
            lambda prompt: aruba_os_steps(prompt, "ssh-aruba-os-switch"), legacy=True)),
        ("ssh:huawei-vrp", lambda: test_ssh_other("ssh-huawei-vrp", "vrp", "<SIM-VRP-01>", huawei_steps)),
    ]
    if args.telnet:
        steps += [
            ("telnet:cisco-ios", test_telnet),
            ("telnet:aruba-os-switch", lambda: test_telnet_persona(
                "telnet-aruba-os-switch", 16324, "aruba-os-switch",
                aruba_os_steps("SIM-ASW-01> ", "telnet-aruba-os-switch"))),
            ("telnet:huawei-vrp", lambda: test_telnet_persona(
                "telnet-huawei-vrp", 16325, "huawei-vrp", huawei_steps("<SIM-VRP-01>"))),
        ]
    steps += [
        ("rest:fortios", test_rest),
        ("rest:aoscx", test_rest_aoscx),
        ("snmp:v2c", test_snmp_v2c),
        ("snmp:v3", test_snmp_v3),
        ("snmp:aruba-v2c", lambda: test_snmp_v2c("snmp-aruba", "snmp-aruba-v2c", 16163,
                                                 "1/1/1", "SIM-CORE-01")),
        ("snmp:aruba-v3", lambda: test_snmp_v3("snmp-aruba", "snmp-aruba-v3", "tarantula-sim-snmp-aruba-v3")),
        ("snmp:huawei-v2c", lambda: test_snmp_v2c("snmp-huawei", "snmp-huawei-v2c", 16165,
                                                  "GigabitEthernet0/0/1", "SIM-CORE-01")),
        ("snmp:huawei-v3", lambda: test_snmp_v3("snmp-huawei", "snmp-huawei-v3", "tarantula-sim-snmp-huawei-v3")),
        ("falhas", test_fault),
        ("isolamento", test_isolation),
    ]
    for label, function in steps:
        try:
            function()
        except (Exception, SystemExit) as error:  # registra a falha e segue para as demais verificações
            check(label, "execução sem exceção", False, repr(error)[:200])
    passed = sum(1 for r in RESULTS if r["status"] == "PASS")
    failed = sum(1 for r in RESULTS if r["status"] == "FAIL")
    skipped = sum(1 for r in RESULTS if r["status"] == "NAO_EXECUTADO")
    if args.json:
        print(json.dumps({"verificacoes": RESULTS, "aprovadas": passed, "falhas": failed,
                          "nao_executadas": skipped, "fixtures_sha256": FIXTURE_HASHES, "meta": META},
                         ensure_ascii=False, indent=2))
    else:
        print(f"RESULTADO: {passed} aprovadas, {failed} falhas, {skipped} não executadas (de {len(RESULTS)})")
    return 0 if failed == 0 and passed > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
