#!/bin/sh
# ForceCommand das personas SSH: toda sessão do usuário tsim abre o motor de persona (DEC-126).
# Sem shell do sistema: o motor só lê comandos da lista da fixture e nunca executa nada do host.
. /etc/tsim/persona.conf
exec python3 -I /opt/tsim/personas/engine.py --fixture "$TSIM_FIXTURE_DIR" --secret /etc/tsim/secret.env --state "/tmp/tsim-state-$(basename "$TSIM_FIXTURE_DIR").json"
