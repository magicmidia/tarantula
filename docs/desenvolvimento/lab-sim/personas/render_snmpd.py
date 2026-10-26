"""Gera o snmpd.conf da persona SNMP (DEC-127/DEC-126; roadmap §4.2 L3). Só biblioteca padrão.

Modo v2c: comunidade só leitura (TSIM_SNMP_COMMUNITY). Modo v3: usuário authPriv SHA/AES (TSIM_SNMPV3_*).
Sistema (sysDescr, sysObjectID, sysName, ...) vem de fixtures/snmp/system.json. ifTable e lldpRemTable
são servidas pelo protocolo pass_persist (snmp_passpersist.py) a partir das fixtures da mesma pasta.
Uso: python3 -I render_snmpd.py --fixture DIR --mode v2c|v3 --out ARQ [--secret ARQ]
"""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from engine import load_secret  # noqa: E402  (mesmo parser KEY=VALUE do motor)

PASS_PERSIST = ["/usr/local/bin/tsim-passpersist"]
SUBTREES = [".1.3.6.1.2.1.2.2", ".1.0.8802.1.1.2.1.4.1"]  # ifEntry e lldpRemEntry


def render(system, mode, secret):
    lines = [
        "# Gerado por render_snmpd.py a partir de fixtures/snmp (sintético; não versionar).",
        "agentAddress udp:161",
        f"sysDescr {system['sysDescr']}",
        f"sysObjectID {system['sysObjectID']}",
        f"sysName {system['sysName']}",
        f"sysLocation {system['sysLocation']}",
        f"sysContact {system['sysContact']}",
        "view all included .1 80",
    ]
    if mode == "v2c":
        lines.append(f"rocommunity {secret['TSIM_SNMP_COMMUNITY']} default")
    elif mode == "v3":
        user = secret["TSIM_SNMPV3_USER"]
        lines.append(f'createUser {user} SHA "{secret["TSIM_SNMPV3_AUTH"]}" AES "{secret["TSIM_SNMPV3_PRIV"]}"')
        lines.append(f"rouser {user} authPriv")
    else:
        raise SystemExit(f"modo SNMP desconhecido: {mode}")
    for subtree in SUBTREES:
        lines.append(f"pass_persist {subtree} {PASS_PERSIST[0]}")
    return "\n".join(lines) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--fixture", required=True)
    ap.add_argument("--mode", required=True, choices=["v2c", "v3"])
    ap.add_argument("--out", required=True)
    ap.add_argument("--secret", default="/etc/tsim/secret.env")
    args = ap.parse_args(argv)
    system = json.loads((Path(args.fixture) / "system.json").read_text(encoding="utf-8"))
    text = render(system, args.mode, load_secret(args.secret))
    Path(args.out).write_text(text, encoding="utf-8")
    os.chmod(args.out, 0o600)
    return 0


if __name__ == "__main__":
    sys.exit(main())
