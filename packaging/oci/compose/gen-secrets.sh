#!/bin/sh
# Gera os segredos do exemplo de composição (07-T4) com valores ALEATÓRIOS, só no disco do operador (nada vai ao Git:
# veja o .gitignore desta pasta). O diretório fica 0700 e cada arquivo 0444: o contêiner (uid 10001) lê o arquivo montado,
# e quem não é o dono do host não atravessa o diretório. Recusa sobrescrever (as chaves não se recuperam: perdê-las inutiliza
# os segredos já gravados; guarde uma cópia FORA do host, junto do backup).
#   sh gen-secrets.sh [diretório]        (padrão: ./secrets)
set -eu

dir=${1:-./secrets}
if [ -e "$dir" ]; then
    echo "gen-secrets: $dir já existe; não sobrescrevo segredos" >&2
    exit 1
fi
umask 077
mkdir -p "$dir"
chmod 0700 "$dir"

put() { # nome valor
    printf '%s' "$2" > "$dir/$1"
    chmod 0444 "$dir/$1"
}
hex() { openssl rand -hex "$1"; }

owner=$(hex 24)
app=$(hex 24)
put pg_admin_password "$(hex 24)"
put db_owner_password "$owner"
put db_app_password "$app"
put db_recovery_password "$(hex 24)"
put database_url "postgres://tarantula_app:${app}@postgres:5432/tarantula"
put migration_database_url "postgres://tarantula_owner:${owner}@postgres:5432/tarantula"
# Cinco chaves de 32 bytes, independentes entre si (o SERVER recusa chaves repetidas).
for name in totp_key artifact_key credential_key package_signing_key recording_key; do
    put "$name" "$(hex 32)"
done
token=$(hex 24)
put nats_token "$token"
put nats_auth.conf "$(printf 'authorization {\n  token: "%s"\n}\n' "$token")"
put app_key "base64:$(openssl rand -base64 32)"

echo "gen-secrets: segredos criados em $dir"
echo "Faltam, por sua conta: a lista de senhas bloqueadas ASSINADA em ./blocklist (passwords.txt + passwords.txt.sig) e a chave pública dela no .env."
echo "O canal de AGENTs exige também certificado, chave e CA (ou a PKI gerenciada, que acrescenta TARANTULA_PKI_KEY): veja env.example."
