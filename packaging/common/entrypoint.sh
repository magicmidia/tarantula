#!/bin/sh
# Segredos por arquivo (07-T4/07-T2). O SERVER e a WEB leem chaves e URLs de banco só de variáveis de ambiente;
# aqui `NOME_FILE=/caminho` vira `NOME=<conteúdo>` no processo filho, sem gravar nada em disco e sem segredo na
# imagem. Só os nomes listados em TARANTULA_SECRET_ENV (separados por espaço) são tratados: nenhum outro `*_FILE`
# é tocado (o SERVER já lê `TARANTULA_NATS_*_FILE` e `TARANTULA_ARTIFACT_S3_SECRET_ACCESS_KEY_FILE` sozinho).
# Falha fechada (saída 64): nome inválido em TARANTULA_SECRET_ENV, variável e arquivo juntos, `NOME_FILE` definido mas vazio,
# arquivo ausente/ilegível ou vazio.
set -eu
set -f # o nome vem do ambiente: sem expansão de curinga ao percorrer a lista

for name in ${TARANTULA_SECRET_ENV:-}; do
    # O nome entra num `eval` abaixo: só [A-Z0-9_] e sem dígito no começo (nada de `;`, `$`, `}` ou aspas).
    case $name in
        *[!A-Z0-9_]* | [0-9]*)
            echo "entrypoint: nome inválido em TARANTULA_SECRET_ENV (só A-Z, 0-9 e _): $name" >&2
            exit 64
            ;;
    esac
    eval "declared=\${${name}_FILE+x}"
    [ -n "$declared" ] || continue
    eval "file=\${${name}_FILE}"
    if [ -z "$file" ]; then
        echo "entrypoint: ${name}_FILE está definido mas vazio" >&2
        exit 64
    fi
    eval "current=\${${name}:-}"
    if [ -n "$current" ]; then
        echo "entrypoint: ${name} e ${name}_FILE foram definidos juntos; use só um" >&2
        exit 64
    fi
    if [ ! -f "$file" ] || [ ! -r "$file" ]; then
        echo "entrypoint: ${name}_FILE não aponta para um arquivo legível" >&2
        exit 64
    fi
    value=$(cat "$file")
    if [ -z "$value" ]; then
        echo "entrypoint: o arquivo de ${name}_FILE está vazio" >&2
        exit 64
    fi
    export "$name=$value"
    unset "${name}_FILE"
done

set +f
exec "$@"
