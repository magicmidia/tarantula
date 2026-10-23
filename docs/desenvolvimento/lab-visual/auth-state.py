"""Faz login na WEB do laboratório com cada papel e grava storageState do Playwright.

Saída: .local/lab/auth/<slug>.json (cookies de sessão sintéticos; a sessão expira após 15 min de inatividade).
Uso: python -X utf8 auth-state.py [slug ...]   (padrão: admin orgadmin operador leitor)
Sem navegador: replica o POST /login do formulário (CSRF via cookie XSRF-TOKEN).
"""
import http.client
import json
import sys
import urllib.parse
from http.cookies import SimpleCookie

from lablib import LAB, load_state, totp, wait_next_step


def login(port: int, user: dict):
    jar: dict[str, str] = {}

    def request(method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
        merged = {"Accept": "text/html", "Cookie": "; ".join(f"{k}={v}" for k, v in jar.items())}
        merged.update(headers or {})
        connection.request(method, path, body=body, headers=merged)
        response = connection.getresponse()
        response.read()
        for header in response.headers.get_all("Set-Cookie") or []:
            for name, morsel in SimpleCookie(header).items():
                jar[name] = morsel.value
        return response

    request("GET", "/login")
    form = urllib.parse.urlencode(
        {"username": user["username"], "password": user["password"], "totp": totp(user["totp_base32"])}
    )
    response = request(
        "POST", "/login", form,
        {"Content-Type": "application/x-www-form-urlencoded",
         "X-XSRF-TOKEN": urllib.parse.unquote(jar.get("XSRF-TOKEN", ""))},
    )
    location = response.headers.get("Location", "")
    if response.status != 302 or location.endswith("/login"):
        return None
    check = request("GET", "/organizations")
    return jar if check.status == 200 else None


def main() -> None:
    state = load_state()
    port = state["ports"]["web"]
    slugs = sys.argv[1:] or ["admin", "orgadmin", "operador", "leitor"]
    out = LAB / "auth"
    out.mkdir(parents=True, exist_ok=True)
    for slug in slugs:
        user = state["users"][slug]
        jar = login(port, user)
        if jar is None:  # passo TOTP possivelmente já consumido: tenta uma vez na próxima janela
            wait_next_step()
            jar = login(port, user)
        if jar is None:
            sys.exit(f"login recusado para '{slug}' (confira o SERVER e a WEB)")
        cookies = [
            {"name": name, "value": value, "domain": "127.0.0.1", "path": "/", "expires": -1,
             "httpOnly": name != "XSRF-TOKEN", "secure": False, "sameSite": "Lax"}
            for name, value in jar.items()
        ]
        (out / f"{slug}.json").write_text(json.dumps({"cookies": cookies, "origins": []}), encoding="utf-8")
        print(f"{slug}: {out / (slug + '.json')}")


main()
