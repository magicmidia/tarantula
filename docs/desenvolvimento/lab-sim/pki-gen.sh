#!/bin/sh
# Gera e verifica a PKI de TESTE do laboratório de simuladores (roadmap §4.2 L1).
# Executado DENTRO de contêiner com openssl (lab_sim.py pki). Não usa rede (--network none).
#   Entrada: /in (somente leitura: ca.cnf). Saída: /out (.local/lab-sim/pki no host).
# Uso: sh /in/pki-gen.sh [gen|verify]
#   gen    (padrão): gera se /out/.gerado não existir; em seguida verifica sempre.
#   verify: só verifica os certificados já existentes em /out.
# Dados sintéticos. Chaves privadas só saem do contêiner para /out (ignorado pelo Git).
set -eu

MODE="${1:-gen}"
export TSIM_WORK=/work
CNF=/in/ca.cnf
OUT=/out
W=/work
INT="$OUT/int-ca.crt"
FAILS=0

mkdir -p "$W"
: > "$W/verificacao.txt"

log() {
    printf '%s\n' "$*" | tee -a "$W/verificacao.txt"
}
pass() { log "PASS $1"; }
fail() { log "FAIL $1"; FAILS=$((FAILS + 1)); }

# ---- Geração ----------------------------------------------------------------------------------

key_csr() { # key_csr <base> <CN>: chave EC P-256 e CSR
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$1.key"
    openssl req -config "$CNF" -new -key "$1.key" -out "$1.csr" \
        -subj "/O=Tarantula Laboratorio (sintetico)/CN=$2"
}

sign() { # sign <secao-ca> <csr> <extensoes> <saida.crt> [args do openssl ca]
    ca="$1"; csr="$2"; ext="$3"; crt="$4"; shift 4
    openssl ca -config "$CNF" -name "$ca" -batch -notext -in "$csr" -out "$crt" -extensions "$ext" "$@" >/dev/null
}

gen() {
    rm -rf "$W/root" "$W/int" "$W/rogue" "$W/leaf"
    mkdir -p "$W/root/newcerts" "$W/int/newcerts" "$W/rogue/newcerts" "$W/leaf"
    for d in root int rogue; do : > "$W/$d/index.txt"; echo 1000 > "$W/$d/serial"; done

    # Raiz de teste (autoassinada, 10 anos).
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$W/root/root-ca.key"
    openssl req -config "$CNF" -new -x509 -key "$W/root/root-ca.key" -out "$W/root/root-ca.crt" \
        -days 3650 -extensions v3_root_ca \
        -subj "/O=Tarantula Laboratorio (sintetico)/CN=Tarantula Lab Root CA (teste)"

    # Intermediária de teste, assinada pela raiz (5 anos).
    key_csr "$W/int/int-ca" "Tarantula Lab Intermediate CA (teste)"
    sign tsim_root_ca "$W/int/int-ca.csr" v3_int_ca "$W/int/int-ca.crt" -days 1825

    # CA NÃO confiável ("CA errada"): autoassinada fora da cadeia de confiança do laboratório.
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$W/rogue/rogue-ca.key"
    openssl req -config "$CNF" -new -x509 -key "$W/rogue/rogue-ca.key" -out "$W/rogue/rogue-ca.crt" \
        -days 3650 -extensions v3_root_ca \
        -subj "/O=Tarantula Laboratorio (sintetico)/CN=CA nao confiavel (teste)"

    # Servidor (mTLS do SERVER; SAN DNS tarantula-sim.test e IP 127.0.0.1).
    key_csr "$W/leaf/server" "tarantula-sim.test"
    sign tsim_int_ca "$W/leaf/server.csr" v3_server "$W/leaf/server.crt" -days 365

    # AGENT válido: 180 dias, identidade esperada urn:tarantula:agent:lab-01.
    key_csr "$W/leaf/agent-lab-01" "agent-lab-01"
    sign tsim_int_ca "$W/leaf/agent-lab-01.csr" v3_agent_valid "$W/leaf/agent-lab-01.crt" -days 180

    # AGENT vencido: validade de 2023-01-01 a 2023-06-01.
    key_csr "$W/leaf/agent-lab-02-expired" "agent-lab-02"
    sign tsim_int_ca "$W/leaf/agent-lab-02-expired.csr" v3_agent_expired "$W/leaf/agent-lab-02-expired.crt" \
        -startdate 20230101000000Z -enddate 20230601000000Z

    # AGENT com SAN errado (lab-99 em vez de lab-01), cadeia válida.
    key_csr "$W/leaf/agent-lab-99-wrong-san" "agent-lab-99"
    sign tsim_int_ca "$W/leaf/agent-lab-99-wrong-san.csr" v3_agent_wrong_san \
        "$W/leaf/agent-lab-99-wrong-san.crt" -days 180

    # AGENT com identidade lab-01, mas emitido pela CA NÃO confiável.
    key_csr "$W/leaf/agent-lab-01-wrong-ca" "agent-lab-01"
    sign tsim_rogue_ca "$W/leaf/agent-lab-01-wrong-ca.csr" v3_agent_wrong_ca \
        "$W/leaf/agent-lab-01-wrong-ca.crt" -days 180

    cat "$W/int/int-ca.crt" "$W/root/root-ca.crt" > "$W/ca-chain.pem"

    # Exportação: certificados e chaves (sintéticas) para /out; CSRs e bancos ficam no contêiner.
    mkdir -p "$OUT"
    cp "$W/root/root-ca.crt" "$W/root/root-ca.key" "$W/int/int-ca.crt" "$W/int/int-ca.key" \
       "$W/rogue/rogue-ca.crt" "$W/rogue/rogue-ca.key" "$W/ca-chain.pem" "$OUT/"
    cp "$W"/leaf/*.crt "$W"/leaf/*.key "$OUT/"
    printf 'gerado em %s por %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(openssl version)" > "$OUT/.gerado"
}

# ---- Verificação (sempre sobre os arquivos exportados em /out) --------------------------------

# case_verify <ok|fail> <padrao-esperado-se-fail> <cafile> <purpose> <cert> <descricao>
case_verify() {
    rc=0
    out=$(openssl verify -CAfile "$3" -untrusted "$INT" -purpose "$4" "$OUT/$5" 2>&1) || rc=$?
    if [ "$1" = ok ]; then
        if [ "$rc" -eq 0 ] && printf '%s\n' "$out" | grep -q ': OK$'; then pass "$6 (openssl verify OK)"
        else fail "$6: $out"; fi
    else
        if [ "$rc" -ne 0 ] && printf '%s\n' "$out" | grep -q "$2"; then pass "$6 (rejeitado: $2)"
        else fail "$6: esperado rejeicao '$2', obtido: $out"; fi
    fi
}

days_valid() { # dias entre notBefore e notAfter
    s=$(openssl x509 -in "$1" -noout -startdate | cut -d= -f2)
    e=$(openssl x509 -in "$1" -noout -enddate | cut -d= -f2)
    echo $(( ($(date -u -d "$e" +%s) - $(date -u -d "$s" +%s)) / 86400 ))
}

verify_all() {
    cd "$OUT"
    log "== openssl verify (raiz de teste: root-ca.crt; intermediaria: int-ca.crt) =="
    case_verify ok x root-ca.crt sslserver server.crt "servidor com cadeia valida"
    case_verify ok x root-ca.crt sslclient agent-lab-01.crt "AGENT lab-01 valido"
    case_verify fail "certificate has expired" root-ca.crt sslclient agent-lab-02-expired.crt "AGENT vencido"
    case_verify fail "unable to get local issuer certificate" root-ca.crt sslclient \
        agent-lab-01-wrong-ca.crt "AGENT de CA errada"
    case_verify ok x root-ca.crt sslclient agent-lab-99-wrong-san.crt \
        "AGENT com SAN errado (cadeia valida; a identidade e checada a parte)"
    case_verify ok x rogue-ca.crt sslclient agent-lab-01-wrong-ca.crt \
        "controle: AGENT de CA errada so valida contra a propria CA nao confiavel"

    dv=$(days_valid agent-lab-01.crt)
    if [ "$dv" -eq 180 ]; then pass "AGENT lab-01 com validade de 180 dias"; else fail "validade do AGENT lab-01: $dv dias"; fi

    if openssl x509 -in agent-lab-01.crt -noout -ext subjectAltName | grep -q 'URI:urn:tarantula:agent:lab-01'; then
        pass "SAN do AGENT lab-01 = urn:tarantula:agent:lab-01"
    else fail "SAN do AGENT lab-01 inesperado"; fi
    if openssl x509 -in agent-lab-99-wrong-san.crt -noout -ext subjectAltName | grep -q 'lab-99' \
        && ! openssl x509 -in agent-lab-99-wrong-san.crt -noout -ext subjectAltName | grep -q 'lab-01'; then
        pass "SAN do AGENT errado difere da identidade esperada (lab-99 != lab-01)"
    else fail "SAN do AGENT errado inesperado"; fi
    if openssl x509 -in agent-lab-01-wrong-ca.crt -noout -issuer | grep -q 'nao confiavel'; then
        pass "AGENT de CA errada emitido pela CA nao confiavel"
    else fail "emissor do AGENT de CA errada inesperado"; fi
    if [ "$(openssl x509 -in int-ca.crt -noout -ext basicConstraints | tail -1 | tr -d ' ')" = 'CA:TRUE,pathlen:0' ]; then
        pass "intermediaria com pathlen:0"
    else fail "basicConstraints da intermediaria inesperado"; fi
}

case "$MODE" in
    gen)
        if [ -f "$OUT/.gerado" ]; then
            log "PKI ja gerada em /out (.gerado presente): reaproveitando; use 'lab_sim.py pki --regenerate' para recriar."
        else
            log "Gerando PKI de teste (sintetica) ..."
            gen
        fi
        ;;
    verify) ;;
    *) echo "uso: pki-gen.sh [gen|verify]" >&2; exit 2 ;;
esac

verify_all
cp "$W/verificacao.txt" "$OUT/verificacao.txt"
if [ "$FAILS" -ne 0 ]; then
    log "RESULTADO: $FAILS falha(s)"
    exit 1
fi
log "RESULTADO: todas as verificacoes passaram"
