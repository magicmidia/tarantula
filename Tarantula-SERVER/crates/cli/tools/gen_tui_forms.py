#!/usr/bin/env python3
"""Gera `src/tui/forms_data.rs` (06-T5): os campos de formulario de cada operacao com corpo JSON, lidos do
`protocol/admin.openapi.yaml`. A TUI usa a tabela so para montar o formulario (nome, tipo, obrigatorio, valores
validos); o SERVER valida de verdade. `--check` falha se o arquivo gerado divergir da OpenAPI.

Uso: python -X utf8 Tarantula-SERVER/crates/cli/tools/gen_tui_forms.py [--check]
Requer PyYAML (ferramenta de desenvolvimento; o produto nao depende dele).
"""
import json
import pathlib
import sys

import yaml

HERE = pathlib.Path(__file__).resolve().parent
CRATE = HERE.parent
OPENAPI = CRATE.parent.parent / "protocol" / "admin.openapi.yaml"
OUT = CRATE / "src" / "tui" / "forms_data.rs"
MANIFEST = CRATE / "parity.json"

# Operacoes cujo corpo a TUI monta em tela propria (segredo, TOTP gerado, credencial): nunca no formulario generico.
SPECIAL = {"login", "changeCurrentPassword", "rotateCurrentTotp", "disableOwnMfa", "enableOwnMfa", "createUser"}
# Campos que nunca entram num formulario generico: vao por campo mascarado (ou, o segredo da credencial, por arquivo).
SECRET_FIELDS = {"totp_code", "secret"}


def is_secret(name: str, prop: dict) -> bool:
    """Segredo pelo nome OU pelo que o schema declara (`writeOnly`, `format: password`): nunca vira campo de texto
    comum no formulario generico (seria desenhado, e colavel, como qualquer outro)."""
    return name in SECRET_FIELDS or bool(prop.get("writeOnly")) or prop.get("format") == "password"


def build_rows(spec: dict, known: set) -> list:
    comp = spec["components"]["schemas"]

    def res(schema):
        while isinstance(schema, dict) and "$ref" in schema:
            schema = comp[schema["$ref"].split("/")[-1]]
        return schema

    def kind(prop):
        prop = res(prop)
        kinds = prop.get("type")
        if isinstance(kinds, list):
            kinds = [k for k in kinds if k != "null"]
            kinds = kinds[0] if len(kinds) == 1 else None
        if any(k in prop for k in ("anyOf", "oneOf", "allOf")):
            return "K::Json"
        if prop.get("enum"):
            values = ", ".join(json.dumps(v) for v in prop["enum"] if isinstance(v, str))
            return f"K::Enum(&[{values}])"
        if kinds == "string":
            return "K::Str"
        if kinds == "integer":
            return "K::Int"
        if kinds == "boolean":
            return "K::Bool"
        if kinds == "array":
            item = res(prop.get("items", {}))
            if item.get("type") == "string" and not item.get("enum"):
                return "K::List"
            if item.get("type") == "integer":
                return "K::IntList"
        return "K::Json"

    rows = []
    for path, item in spec["paths"].items():
        for method, op in item.items():
            if method not in ("get", "post", "put", "patch", "delete"):
                continue
            op_id = op["operationId"]
            body = op.get("requestBody")
            if not body or op_id not in known or op_id in SPECIAL:
                continue
            content = body["content"]
            if "application/json" not in content:
                continue
            schema = res(content["application/json"]["schema"])
            required = set(schema.get("required", []))
            fields = []
            for name, prop in schema.get("properties", {}).items():
                if is_secret(name, res(prop)):
                    continue
                nullable = isinstance(res(prop).get("type"), list) and "null" in res(prop)["type"]
                fields.append(
                    f'F {{ name: "{name}", kind: {kind(prop)}, required: {str(name in required).lower()}, nullable: {str(nullable).lower()} }}'
                )
            rows.append((op_id, fields))
    rows.sort()
    return rows


def main() -> int:
    spec = yaml.safe_load(OPENAPI.read_text(encoding="utf-8"))
    known = set(json.loads(MANIFEST.read_text(encoding="utf-8"))["operations"])
    rows = build_rows(spec, known)
    out = [
        "//! GERADO por `crates/cli/tools/gen_tui_forms.py` a partir de `protocol/admin.openapi.yaml` (06-T5): NAO editar.",
        "//! Os campos do corpo JSON de cada operacao, so para a TUI montar o formulario; o SERVER valida de verdade.",
        "",
        "use super::forms::{F, K};",
        "",
        "#[rustfmt::skip]",
        "pub static FORMS: &[(&str, &[F])] = &[",
    ]
    for op_id, fields in rows:
        out.append(f'    ("{op_id}", &[')
        out.extend(f"        {f}," for f in fields)
        out.append("    ]),")
    out.append("];")
    text = "\n".join(out) + "\n"
    if "--check" in sys.argv:
        current = OUT.read_text(encoding="utf-8") if OUT.exists() else ""
        if current.replace("\r\n", "\n") != text:
            print("forms_data.rs diverge da OpenAPI: rode o gerador sem --check", file=sys.stderr)
            return 1
        print(f"ok: {len(rows)} operacoes com formulario")
        return 0
    OUT.write_text(text, encoding="utf-8", newline="\n")
    print(f"gerado: {OUT} ({len(rows)} operacoes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
