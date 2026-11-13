"""Subagente pass_persist do Net-SNMP para as personas SNMP (DEC-127/DEC-126). Só biblioteca padrão.

Serve ifTable (ifEntry, RFC 2863) e lldpRemTable (IEEE 802.1AB; colunas 4 a 9, com os subtipos) a partir de fixtures/snmp/*.json.
Protocolo do snmpd: PING->PONG; get/getnext OID -> OID/TIPO/VALOR ou NONE; set -> not-writable (somente leitura).
Limitação: ifXTable (ifName, ifAlias) não é servida nesta versão.
"""
import json
import sys
from pathlib import Path

IF_ENTRY = (1, 3, 6, 1, 2, 1, 2, 2, 1)
LLDP_REM = (1, 0, 8802, 1, 1, 2, 1, 4, 1, 1)


def parse_oid(text):
    return tuple(int(part) for part in text.strip().strip(".").split("."))


def fixture_dir():
    for raw in Path("/etc/tsim/persona.conf").read_text(encoding="utf-8").splitlines():
        if raw.startswith("TSIM_FIXTURE_DIR="):
            return Path(raw.partition("=")[2].strip())
    raise SystemExit("TSIM_FIXTURE_DIR ausente em /etc/tsim/persona.conf")


def build(snmp_dir):
    rows = {}
    for itf in json.loads((snmp_dir / "interfaces.json").read_text(encoding="utf-8"))["interfaces"]:
        i = itf["ifIndex"]
        rows[IF_ENTRY + (1, i)] = ("INTEGER", i)
        rows[IF_ENTRY + (2, i)] = ("STRING", itf["ifDescr"])
        rows[IF_ENTRY + (3, i)] = ("INTEGER", itf["ifType"])
        rows[IF_ENTRY + (4, i)] = ("INTEGER", itf["ifMtu"])
        rows[IF_ENTRY + (5, i)] = ("Gauge32", itf["ifSpeed"])
        rows[IF_ENTRY + (7, i)] = ("INTEGER", itf["ifAdminStatus"])
        rows[IF_ENTRY + (8, i)] = ("INTEGER", itf["ifOperStatus"])
    for nb in json.loads((snmp_dir / "lldp.json").read_text(encoding="utf-8"))["neighbors"]:
        key = (0, nb["localPortNum"], nb["index"])  # lldpRemTimeMark.lldpRemLocalPortNum.lldpRemIndex
        # Subtipos (colunas 4 e 6): pass_persist só serve texto, então o identificador é texto e o subtipo é
        # "local" (7) para o chassi e "interfaceName" (5) para a porta, salvo `chassisIdSubtype`/`portIdSubtype` na fixture.
        rows[LLDP_REM + (4,) + key] = ("INTEGER", nb.get("chassisIdSubtype", 7))
        rows[LLDP_REM + (5,) + key] = ("STRING", nb["chassisId"])
        rows[LLDP_REM + (6,) + key] = ("INTEGER", nb.get("portIdSubtype", 5))
        rows[LLDP_REM + (7,) + key] = ("STRING", nb["portId"])
        rows[LLDP_REM + (8,) + key] = ("STRING", nb["portDesc"])
        rows[LLDP_REM + (9,) + key] = ("STRING", nb["sysName"])
    return sorted(rows.items())


def answer(rows, command, wanted):
    if command == "get":
        for key, (kind, value) in rows:
            if key == wanted:
                return key, kind, value
        return None
    for key, (kind, value) in rows:  # getnext: primeiro OID estritamente maior
        if key > wanted:
            return key, kind, value
    return None


def main():
    rows = build(fixture_dir())
    out = sys.stdout
    while True:
        line = sys.stdin.readline()
        if not line:
            break
        command = line.strip()
        if command == "PING":
            out.write("PONG\n")
        elif command == "set":
            for _ in range(3):  # OID, tipo e valor chegam em linhas próprias
                sys.stdin.readline()
            out.write("not-writable\n")
        elif command in ("get", "getnext"):
            try:
                wanted = parse_oid(sys.stdin.readline())
            except ValueError:
                out.write("NONE\n")
            else:
                found = answer(rows, command, wanted)
                if found is None:
                    out.write("NONE\n")
                else:
                    key, kind, value = found
                    out.write(f"{'.' + '.'.join(map(str, key))}\n{kind}\n{value}\n")
        else:
            out.write("NONE\n")
        out.flush()


if __name__ == "__main__":
    main()
