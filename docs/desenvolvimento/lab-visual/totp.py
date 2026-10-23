"""Imprime o código TOTP atual de um usuário sintético do laboratório (para testes automatizados).

Uso: python -X utf8 totp.py <admin|orgadmin|operador|leitor|orgadmin-b|suspenso|exmembro|username>
O SERVER recusa reutilizar um passo já consumido: um login por usuário a cada janela de 30 s.
"""
import sys

from lablib import load_state, totp

state = load_state()
key = sys.argv[1] if len(sys.argv) == 2 else None
users = state["users"]
match = users.get(key) or next((u for u in users.values() if u["username"] == key), None)
if match is None:
    sys.exit("usuário desconhecido; opções: " + ", ".join(users))
print(totp(match["totp_base32"]))
