"""Testes de `gen_tui_forms.py`: um campo secreto (nome, `writeOnly` ou `format: password`) nunca entra no formulario
generico da TUI. Rodar: python -X utf8 -m unittest discover -s Tarantula-SERVER/crates/cli/tools -p "test_*.py"
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

import gen_tui_forms as gen  # noqa: E402


def spec_with(properties: dict) -> dict:
    return {
        "components": {"schemas": {}},
        "paths": {
            "/things": {
                "post": {
                    "operationId": "createThing",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"type": "object", "required": ["name"], "properties": properties}
                            }
                        }
                    },
                }
            }
        },
    }


class SecretFieldsAreNeverFormFields(unittest.TestCase):
    def names(self, properties: dict) -> list:
        rows = gen.build_rows(spec_with(properties), {"createThing"})
        self.assertEqual(len(rows), 1)
        return [f.split('"')[1] for f in rows[0][1]]

    def test_write_only_and_password_format_and_known_names_are_excluded(self):
        names = self.names(
            {
                "name": {"type": "string"},
                "api_key": {"type": "string", "writeOnly": True},
                "pin": {"type": "string", "format": "password"},
                "secret": {"type": "object"},
                "totp_code": {"type": "string"},
            }
        )
        self.assertEqual(names, ["name"])

    def test_control_an_ordinary_field_next_to_them_stays(self):
        names = self.names({"name": {"type": "string"}, "note": {"type": "string", "format": "uri"}})
        self.assertEqual(names, ["name", "note"])

    def test_the_rule_looks_through_a_reference(self):
        spec = spec_with({"name": {"type": "string"}, "token": {"$ref": "#/components/schemas/Hidden"}})
        spec["components"]["schemas"]["Hidden"] = {"type": "string", "writeOnly": True}
        rows = gen.build_rows(spec, {"createThing"})
        self.assertEqual([f.split('"')[1] for f in rows[0][1]], ["name"])


if __name__ == "__main__":
    unittest.main()
