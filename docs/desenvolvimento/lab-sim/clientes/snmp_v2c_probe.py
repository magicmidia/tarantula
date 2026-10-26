"""Sonda SNMP v2c GET com BER próprio (stdlib), executada num contêiner cliente da rede interna (DEC-126).

Motivo: no WSL o UDP publicado pelo Podman não alcança o host Windows (observado em 23/10/2026: ICMP
inalcançável); a sonda roda dentro de tarantula-sim-net, onde o snmpd responde.
Uso: python3 -I /clientes/snmp_v2c_probe.py --host NOME --community-file ARQ|--community TEXTO OID [OID ...]
Imprime JSON {"OID": "valor"} ou {"erro": "..."}. Não imprime a comunidade.
"""
import argparse
import json
import socket


def ber_len(n):
    if n < 128:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag, value):
    return bytes([tag]) + ber_len(len(value)) + value


def base128(n):
    out = [n & 0x7F]
    n >>= 7
    while n:
        out.append(0x80 | (n & 0x7F))
        n >>= 7
    return bytes(reversed(out))


def ber_oid(dotted):
    parts = [int(x) for x in dotted.split(".")]
    return tlv(0x06, base128(40 * parts[0] + parts[1]) + b"".join(base128(p) for p in parts[2:]))


def ber_int(n):
    return tlv(0x02, n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True))


def build_get(community, oids, request_id):
    varbinds = b"".join(tlv(0x30, ber_oid(o) + tlv(0x05, b"")) for o in oids)
    pdu = tlv(0xA0, ber_int(request_id) + ber_int(0) + ber_int(0) + tlv(0x30, varbinds))
    return tlv(0x30, ber_int(1) + tlv(0x04, community.encode()) + pdu)  # versão 1 = SNMPv2c


def ber_read(buf, pos):
    tag, length = buf[pos], buf[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(buf[pos:pos + count], "big")
        pos += count
    return tag, buf[pos:pos + length], pos + length


def children(value):
    out, pos = [], 0
    while pos < len(value):
        tag, val, pos = ber_read(value, pos)
        out.append((tag, val))
    return out


def decode_oid(value):
    nums, cur = [], 0
    for byte in value:
        cur = (cur << 7) | (byte & 0x7F)
        if not byte & 0x80:
            nums.append(cur)
            cur = 0
    first = nums[0]
    return ".".join(str(x) for x in [first // 40, first % 40] + nums[1:])


def parse_response(packet):
    _, message, _ = ber_read(packet, 0)
    pdu = children(message)[2][1]
    if children(message)[2][0] != 0xA2:
        raise ValueError("PDU inesperado")
    varbinds = children(children(pdu)[3][1])
    values = {}
    for _, vb in varbinds:
        oid_tag, oid_val = children(vb)[0]
        value_tag, value = children(vb)[1]
        if value_tag == 0x04:
            values[decode_oid(oid_val)] = value.decode("utf-8", "replace")
        elif value_tag == 0x06:  # OBJECT IDENTIFIER (ex.: sysObjectID)
            values[decode_oid(oid_val)] = decode_oid(value)
        else:
            values[decode_oid(oid_val)] = value.hex()
    return values


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", required=True)
    ap.add_argument("--port", type=int, default=161)
    ap.add_argument("--community-file")
    ap.add_argument("--community")
    ap.add_argument("oids", nargs="+")
    args = ap.parse_args()
    community = args.community
    if args.community_file:
        for line in open(args.community_file, encoding="utf-8").read().splitlines():
            if line.startswith("TSIM_SNMP_COMMUNITY="):
                community = line.partition("=")[2].strip()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(3)
        sock.sendto(build_get(community or "", args.oids, 1), (args.host, args.port))
        try:
            data, _ = sock.recvfrom(65535)
        except socket.timeout:
            print(json.dumps({"erro": "sem resposta (tempo esgotado)"}))
            return 1
    print(json.dumps(parse_response(data), ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
