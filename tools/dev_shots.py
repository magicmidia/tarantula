"""`dev_up.py shots`: login real no navegador (Playwright do projeto, em Tarantula-WEB/node_modules) e um PNG de cada tela navegável do ambiente local.

Chamado por `tools/dev_up.py` (recebe o módulo `dev_up` como `U`). Só biblioteca padrão aqui; a captura é `dev_shots.mjs` (Node). Tudo em 127.0.0.1.
Saída (padrão `.shots/`, ignorada pelo Git): `NN-tela.png` (1440x900), `relatorio.md` (tela, URL, status, erros de console, HTTP >= 400, vazio, PNG),
`results.json` e o ensaio do terminal remoto. Credenciais vêm de `.local/dev/segredos.json`, vão ao Node só por variável de ambiente e nunca são impressas.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

import dev_full

GLOBAL_SCREENS = [("Visão geral", "/"), ("Organizações", "/organizations"), ("Usuários", "/users"), ("Atividade (instalação)", "/activity"),
                  ("Changelog", "/changelog"), ("Configurações: Geral", "/settings/general"), ("Configurações: Segurança", "/settings/security"),
                  ("Configurações: Organizações", "/settings/organizations"), ("Configurações: Manutenção", "/settings/maintenance"),
                  ("Configurações: Destinos de webhook", "/settings/notification-destinations")]
ORG_SCREENS = [("Membros", "members"), ("Ativos", "assets"), ("Sites", "sites"), ("Credenciais", "credentials"), ("Agendas", "schedules"),
               ("Sondas de status", "status-schedules"), ("Alertas", "alerts"), ("Alertas: configurações", "alerts/settings"),
               ("Conformidade", "compliance"), ("Conformidade: mudanças", "compliance/changes"), ("Topologia", "topology"),
               ("Ferramentas", "tools"), ("Atividade (organização)", "activity"), ("Logs do AGENT", "agent-logs"),
               ("Contas de serviço", "service-accounts"), ("Inscrição de AGENT", "agent-enrollment-grants"),
               ("Configurações: Retenção", "retention"), ("Configurações: Exportação Git", "git-export"),
               ("Configurações: Notificações", "settings/notifications"), ("Configurações: Terminal", "settings/terminal"),
               ("Configurações: Entrega de credenciais", "credential-policy")]
DETAIL_ASSETS = ["sim-lab-write", "sim-cisco-ios"]  # um com versões/diff, um só com status


def mfa_enabled(U, username: str) -> bool:
    sql = f"SELECT mfa_enabled FROM tarantula.users WHERE username = '{username.replace(chr(39), chr(39) * 2)}';"
    out = U.podman("exec", "-i", U.PG_C, "psql", "-U", U.PG_SUPER, "-d", U.DB_NAME, "-t", "-A", "-v", "ON_ERROR_STOP=1", "-q", input=sql)
    return out.stdout.strip() == "t"


def next_code(U, estado: dict, name: str, secret: str) -> str:
    """Código TOTP de um passo ainda não usado por esta conta (o SERVER recusa reusar um passo)."""
    used = estado.setdefault("shots_steps", {})
    now = time.time()
    if int(now // 30) <= used.get(name, -1):
        time.sleep(30 - now % 30 + 0.5)
    step = int(time.time() // 30)
    used[name] = step
    U.save_estado(estado)
    return U.totp_code(secret, step)


def admin_token(U, estado: dict, seg: dict) -> tuple[str, str | None]:
    """Token da API do administrador (para descobrir ids) e o código TOTP para o login do navegador (None se o segundo fator está desligado)."""
    admin = seg["admin"]
    mfa = mfa_enabled(U, admin["username"])
    body = {"username": admin["username"], "password": admin["password"]}
    if mfa:
        body["totp"] = U.fresh_totp(estado, seg, consume=True)[0]
    status, payload = U.server_api(estado, "POST", "/api/v1/auth/login", body)
    if status != 200 or not payload or "token" not in payload:
        raise U.DevError(f"login do administrador pela API recusado (HTTP {status})")
    return payload["token"], (U.fresh_totp(estado, seg, consume=True)[0] if mfa else None)


def screens(U, estado: dict, api, token: str) -> tuple[list[dict], dict | None]:
    org = estado.get("lab", {}).get("org")
    if not org:
        orgs = api.listing("/organizations", token)
        org = orgs[0]["id"] if orgs else None
    out = [{"title": title, "url": url} for title, url in GLOBAL_SCREENS]
    users = [u for u in api.listing("/users", token) if u["username"] != U.ADMIN_LOGIN]
    if users:
        out.insert(3, {"title": f"Usuário: {users[0]['username']}", "url": f"/users/{users[0]['id']}"})
    terminal = None
    if org:
        out += [{"title": title, "url": f"/organizations/{org}/{path}"} for title, path in ORG_SCREENS]
        assets = {a["hostname"]: a for a in api.listing(f"/organizations/{org}/assets", token)}
        for host in [h for h in DETAIL_ASSETS if h in assets] or list(assets)[:1]:
            out.append({"title": f"Ativo: {host}", "url": f"/organizations/{org}/assets/{assets[host]['id']}"})
        if "sim-lab-pty" in assets:
            terminal = {"org": org, "asset_id": assets["sim-lab-pty"]["id"], "hostname": "sim-lab-pty"}
        for title, path, key in (("Alerta", "alerts", "alerts"), ("Política de conformidade", "compliance/policies", "policies")):
            items = api.listing(f"/organizations/{org}/{key}", token)
            if items:
                out.append({"title": f"{title} (detalhe)", "url": f"/organizations/{org}/{path}/{items[0]['id']}"})
    return out, terminal


def render(results: dict, out: Path, base: str) -> list[str]:
    """`relatorio.md` e a lista (para a saída) das telas vazias ou com problema."""
    rows, problems, empties = [], [], []
    for r in results["screens"]:
        empty = bool(r["empty_hits"])
        cons, http = r["console_errors"], r["http_errors"]
        unavailable = r.get("server_state") == "unavailable" or any(v == "estado unavailable" for v in r["lists"].values())
        bad = r["status"] >= 400 or r["status"] == 0 or r.get("failure") or cons or http or unavailable
        if bad or r["warn_hits"]:
            why = [x for x in (
                f"status {r['status']}" if r["status"] >= 400 or r["status"] == 0 else "", r.get("failure") or "",
                f"{len(cons)} erro(s) de console: " + "; ".join(cons[:2]) if cons else "",
                f"{len(http)} resposta(s) HTTP >= 400: " + "; ".join(http[:3]) if http else "",
                "SERVER indisponível para a tela" if unavailable else "", "aviso: " + "; ".join(r["warn_hits"][:2]) if r["warn_hits"] else "") if x]
            problems.append(f"- **{r['title']}** (`{r['url']}`, `{r['png'] or 'sem PNG'}`): " + " | ".join(why))
        if empty:
            empties.append(f"- **{r['title']}** (`{r['png'] or 'sem PNG'}`): " + "; ".join(r["empty_hits"][:3]))
        cell = lambda items: "<br>".join(i.replace("|", "\\|") for i in items) if items else "-"  # noqa: E731
        lists = ", ".join(f"{k}={v}" for k, v in r["lists"].items()) or "-"
        rows.append(f"| {r['title']} | `{r['url']}` | {r['status']}{' (' + r['failure'] + ')' if r.get('failure') else ''} | {cell(r['console_errors'])} | {cell(r['http_errors'])} | "
                    f"{'sim' if empty else 'não'}{': ' + cell(r['empty_hits'][:2]) if empty else ''} | {lists} | {('`' + r['png'] + '`') if r['png'] else '-'} |")
    lines = [f"# Relatório das telas (ambiente local, {time.strftime('%d/%m/%Y %H:%M')})", "",
             f"Base: `{base}`, janela 1440x900, login real como administrador global de teste. {len(results['screens'])} capturas "
             f"({sum(r['kind'] == 'page' for r in results['screens'])} telas, {sum(r['kind'] == 'tab' for r in results['screens'])} abas). "
             "\"Vazio\" = uma linha da tela começa com \"Nenhum...\", \"Sem dados\", \"Ainda não há\" e semelhantes. A coluna Listas mostra quantos itens cada propriedade da página trouxe do SERVER.", "",
             "## Telas com erro (status, console, HTTP >= 400, SERVER indisponível, aviso de falha)", "", *(problems or ["(nenhuma)"]), "",
             "## Telas ou abas com estado vazio", "", *(empties or ["(nenhuma)"]), "", "## Todas as capturas", "",
             "| Tela | URL | Status | Erros de console | HTTP >= 400 | Vazio | Listas | PNG |", "|---|---|---|---|---|---|---|---|", *rows]
    t = results.get("terminal")
    if t:
        lines += ["", "## Ensaio do terminal remoto (v1, somente leitura)", "", f"- Ativo `{t['asset']}`, usuário de teste `{t['user']}`; PNG `{t['png']}`.",
                  f"- Resultado: **{t['verdict']}**.", f"- Eventos do WebSocket: {', '.join(t['events']) or 'nenhum'}.",
                  f"- Erros de console: {'; '.join(t['console_errors']) or 'nenhum'}.", f"- HTTP >= 400: {'; '.join(t['http_errors']) or 'nenhum'}.",
                  "- Texto da tela:", "", "```", t["screen_text"], "```"]
    (out / "relatorio.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return problems + empties


def capture(U, node: str, out: Path, cfg: dict, env: dict) -> dict:
    """Uma execução do `dev_shots.mjs` (config sem segredos em arquivo; credenciais só no ambiente do filho)."""
    config = out / "config.json"
    config.write_text(json.dumps(cfg, indent=1, ensure_ascii=False), encoding="utf-8")
    try:
        result = subprocess.run([node, str(Path(__file__).resolve().with_name("dev_shots.mjs")), str(config)], env=env, cwd=U.WEB_DIR,
                                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=3000)
    finally:
        config.unlink(missing_ok=True)
    U.say(result.stdout.strip()[-2000:])
    if result.returncode != 0 or not (out / "results.json").exists():
        raise U.DevError(f"a captura falhou (código {result.returncode}): {(result.stderr or '').strip()[-600:]}")
    return json.loads((out / "results.json").read_text(encoding="utf-8"))


def run(U, args) -> int:
    seg, estado = U.load_segredos(), U.load_estado()
    if seg is None or not estado.get("ports"):
        raise U.DevError("ambiente não criado (rode `up` ou `full`)")
    base = f"http://{U.LOOPBACK}:{estado['ports']['web']}"
    if U.http_get(f"{base}/login")[0] != 200 or U.ready_code(estado) != 200:
        raise U.DevError("WEB ou SERVER fora do ar (rode `dev_up.py up` ou `full`)")
    node = shutil.which("node")
    if not node or not (U.WEB_DIR / "node_modules" / "@playwright" / "test").is_dir():
        raise U.DevError("Node e Tarantula-WEB/node_modules/@playwright/test são necessários (`npm.cmd ci` em Tarantula-WEB; os navegadores já vêm do ms-playwright)")
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    for old in list(out.glob("*.png")) + [out / "relatorio.md", out / "results.json", out / "config.json"]:
        old.unlink(missing_ok=True)
    api = dev_full.Api(U, estado)
    token, browser_totp = admin_token(U, estado, seg)
    shot_list, terminal = screens(U, estado, api, token)
    results = {"screens": [], "terminal": None}
    if not args.terminal_only:
        env = {**os.environ, "SHOTS_LOGIN": seg["admin"]["username"], "SHOTS_PASSWORD": seg["admin"]["password"], "SHOTS_TOTP": browser_totp or ""}
        U.say(f"capturando {len(shot_list)} telas em {out} (login real no navegador)")
        results["screens"] = capture(U, node, out, {"base": base, "web_dir": str(U.WEB_DIR), "out": str(out), "screens": shot_list}, env)["screens"]
    operator = seg.get("lab_users", {}).get("operador")
    if not terminal or not operator:
        U.say("(sem o ativo `sim-lab-pty` ou o usuário `dev.operador`: o ensaio do terminal fica de fora; rode `dev_up.py full`)")
    else:  # outro processo e outro código TOTP, calculado só agora (a captura das telas leva minutos)
        env = {**os.environ, "SHOTS_T_LOGIN": operator["username"], "SHOTS_T_PASSWORD": operator["password"],
               "SHOTS_T_TOTP": next_code(U, estado, operator["username"], operator["totp_base32"]) if mfa_enabled(U, operator["username"]) else ""}
        U.say("ensaio do terminal remoto (operador de teste, sim-lab-pty)")
        results["terminal"] = capture(U, node, out, {"base": base, "web_dir": str(U.WEB_DIR), "out": str(out), "screens": [], "terminal_only": True,
                                                     "terminal": terminal}, env)["terminal"]
    problems = render(results, out, base)
    (out / "results.json").write_text(json.dumps(results, indent=1), encoding="utf-8")
    U.say(f"relatório: {out / 'relatorio.md'}")
    U.say(f"{len(results['screens'])} capturas; {len(problems)} tela(s) vazia(s) ou com problema")
    for line in problems:
        U.say(line)
    return 0
