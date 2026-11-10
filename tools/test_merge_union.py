"""Testes de merge_union.py. Rodar: python -X utf8 -m unittest discover -s tools -p "test_merge_union.py"
(ou, de dentro de tools/: python -X utf8 -m unittest test_merge_union)."""
import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import merge_union as mu

ROOT = Path(__file__).resolve().parent.parent
REAL_MANIFEST = ROOT / "Tarantula-SERVER/tests/fixtures/migrations.sha256"
REAL_OPENAPI = ROOT / "Tarantula-SERVER/protocol/admin.openapi.yaml"


def h(n):
    return ("%064x" % n)


def run(*argv):
    err = io.StringIO()
    with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
        code = mu.main([str(a) for a in argv])
    return code, err.getvalue()


class Tmp(unittest.TestCase):
    def setUp(self):
        self._d = tempfile.TemporaryDirectory()
        self.dir = Path(self._d.name)
        self.addCleanup(self._d.cleanup)

    def put(self, name, text):
        p = self.dir / name
        p.write_bytes(text.encode("utf-8"))
        return p


class Manifest(Tmp):
    def conflict(self, eol, diff3=False):
        base = "%s  0001_a.sql" % h(1)
        ours = "%s  0192_ours.sql" % h(2)
        theirs = "%s  0193_theirs.sql" % h(3)
        mid = ["||||||| base"] if diff3 else []
        lines = [base, "<<<<<<< HEAD", ours] + mid + ["=======", theirs, ">>>>>>> branch"]
        return eol.join(lines) + eol, base, ours, theirs

    def test_union_sorted_and_eol_preserved(self):
        for eol in ("\r\n", "\n"):
            text, base, ours, theirs = self.conflict(eol)
            p = self.put("m.sha256", text)
            self.assertEqual(run("manifest", p)[0], 0)
            self.assertEqual(p.read_bytes().decode(), eol.join([base, ours, theirs]) + eol)

    def test_diff3_base_section_is_dropped(self):
        text, base, ours, theirs = self.conflict("\n", diff3=True)
        p = self.put("m.sha256", text)
        self.assertEqual(run("manifest", p)[0], 0)
        self.assertEqual(p.read_text(), "\n".join([base, ours, theirs]) + "\n")

    def test_sorts_by_number_not_by_insertion_order(self):
        a, b = "%s  0200_b.sql" % h(5), "%s  0010_a.sql" % h(6)
        p = self.put("m", "<<<<<<< HEAD\n%s\n=======\n%s\n>>>>>>> x\n" % (a, b))
        self.assertEqual(run("manifest", p)[0], 0)
        self.assertEqual(p.read_text(), b + "\n" + a + "\n")

    def test_same_migration_with_different_hash_is_refused_and_file_untouched(self):
        text = "<<<<<<< HEAD\n%s  0192_x.sql\n=======\n%s  0192_x.sql\n>>>>>>> b\n" % (h(1), h(2))
        p = self.put("m", text)
        code, err = run("manifest", p)
        self.assertEqual(code, 2)
        self.assertIn("imutavel", err)
        self.assertEqual(p.read_text(), text)

    def test_identical_line_on_both_sides_is_deduplicated(self):
        line = "%s  0192_x.sql" % h(1)
        p = self.put("m", "<<<<<<< HEAD\n%s\n=======\n%s\n>>>>>>> b\n" % (line, line))
        self.assertEqual(run("manifest", p)[0], 0)
        self.assertEqual(p.read_text(), line + "\n")

    def test_malformed_line_is_refused(self):
        p = self.put("m", "<<<<<<< HEAD\nnot a manifest line\n=======\n>>>>>>> b\n")
        self.assertEqual(run("manifest", p)[0], 2)

    def test_unclosed_conflict_is_refused(self):
        p = self.put("m", "<<<<<<< HEAD\n%s  0001_a.sql\n=======\n" % h(1))
        self.assertEqual(run("manifest", p)[0], 2)

    @unittest.skipUnless(REAL_MANIFEST.exists(), "manifesto real ausente")
    def test_real_manifest_roundtrip_with_two_sides(self):
        raw = REAL_MANIFEST.read_bytes().decode()
        eol = mu.detect_eol(raw)
        lines = raw.split(eol)[:-1]
        head, ours, theirs = lines[:-2], lines[-2:-1], lines[-1:]
        text = eol.join(head + ["<<<<<<< HEAD"] + theirs + ["======="] + ours + [">>>>>>> b"]) + eol
        p = self.put("real.sha256", text)
        self.assertEqual(run("manifest", p)[0], 0)
        self.assertEqual(p.read_bytes().decode(), raw)  # volta ao arquivo original, byte a byte


class Text(Tmp):
    def test_both_sides_add_sections_keep_both_ours_first(self):
        for eol in ("\n", "\r\n"):
            t = eol.join(["# T", "", "<<<<<<< HEAD", "## A (03-T1)", "texto a", "=======", "## B (03-T2)", "texto b", ">>>>>>> br", "fim"]) + eol
            p = self.put("d.md", t)
            self.assertEqual(run("text", p)[0], 0)
            self.assertEqual(p.read_bytes().decode(), eol.join(["# T", "", "## A (03-T1)", "texto a", "", "## B (03-T2)", "texto b", "fim"]) + eol)

    def test_diff3_with_base_contained_in_both_sides(self):
        t = "<<<<<<< HEAD\nbase\nA\n||||||| b\nbase\n=======\nbase\nB\n>>>>>>> x\n"
        p = self.put("d.md", t)
        self.assertEqual(run("text", p)[0], 0)
        self.assertEqual(p.read_text(), "base\nA\nbase\nB\n")

    def test_diff3_side_that_edits_the_base_is_refused(self):
        t = "<<<<<<< HEAD\nbase editada\n||||||| b\nbase\n=======\nbase\nB\n>>>>>>> x\n"
        p = self.put("d.md", t)
        code, err = run("text", p)
        self.assertEqual(code, 2)
        self.assertEqual(p.read_text(), t)

    def test_without_base_warns(self):
        p = self.put("d.md", "<<<<<<< HEAD\nA\n=======\nB\n>>>>>>> x\n")
        code, err = run("text", p)
        self.assertEqual(code, 0)
        self.assertIn("sem base", err)

    def test_table_rows_join_without_blank_line_and_eof_without_newline(self):
        p = self.put("d.md", "| a |\n<<<<<<< HEAD\n| b |\n=======\n| c |\n>>>>>>> x")
        self.assertEqual(run("text", p)[0], 0)
        self.assertEqual(p.read_text(), "| a |\n| b |\n| c |\n")

    def test_no_markers_is_a_noop(self):
        p = self.put("d.md", "nada\n")
        self.assertEqual(run("text", p)[0], 0)
        self.assertEqual(p.read_text(), "nada\n")


BASE_YAML = """openapi: 3.1.0
paths:
  /a:
    get:
      operationId: getA
      responses:
        '200': { $ref: '#/components/responses/Ok' }
  /b:
    get:
      operationId: getB
components:
  parameters:
    Cursor:
      name: cursor
  securitySchemes:
    bearerAuth:
      type: http
  schemas:
    A:
      type: object
    B:
      type: string
  responses:
    Ok:
      description: ok
"""


def add_path(text, block):
    return text.replace("components:\n", block + "components:\n", 1)


def add_schema(text, block):
    return text.replace("\n  responses:\n", "\n" + block + "  responses:\n", 1)


class OpenApi(Tmp):
    def merge(self, ours, theirs, base=BASE_YAML, eol="\n"):
        conv = lambda t: t.replace("\n", eol)
        o, t, b = self.put("o.yaml", conv(ours)), self.put("t.yaml", conv(theirs)), self.put("b.yaml", conv(base))
        out = self.dir / "out.yaml"
        code, err = run("openapi", o, t, b, out)
        return code, err, (out.read_bytes().decode() if out.exists() else None)

    def test_union_of_new_paths_schemas_and_responses_over_ours(self):
        ours = add_schema(add_path(BASE_YAML, "  /ours:\n    get:\n      operationId: ours\n"), "    OursSchema:\n      type: object\n")
        theirs = add_schema(add_path(BASE_YAML, "  /theirs:\n    post:\n      operationId: theirs\n"), "    TheirsSchema:\n      type: integer\n")
        theirs = theirs.replace("    Cursor:\n      name: cursor\n", "    Cursor:\n      name: cursor\n    Limit:\n      name: limit\n")
        theirs = theirs.replace("    Ok:\n      description: ok\n","    Ok:\n      description: ok\n    Gone:\n      description: gone\n")
        code, err, out = self.merge(ours, theirs)
        self.assertEqual(code, 0, err)
        expected = add_schema(add_path(BASE_YAML, "  /ours:\n    get:\n      operationId: ours\n  /theirs:\n    post:\n      operationId: theirs\n"),
                              "    OursSchema:\n      type: object\n    TheirsSchema:\n      type: integer\n")
        expected = expected.replace("    Cursor:\n      name: cursor\n", "    Cursor:\n      name: cursor\n    Limit:\n      name: limit\n")
        expected = expected.replace("    Ok:\n      description: ok\n","    Ok:\n      description: ok\n    Gone:\n      description: gone\n")
        self.assertEqual(out, expected)

    def test_crlf_of_ours_is_preserved(self):
        theirs = add_path(BASE_YAML, "  /theirs:\n    get:\n      operationId: t\n")
        code, err, out = self.merge(BASE_YAML, theirs, eol="\r\n")
        self.assertEqual(code, 0, err)
        self.assertEqual(out, theirs.replace("\n", "\r\n"))

    def test_same_key_with_different_content_is_refused_and_nothing_written(self):
        ours = add_path(BASE_YAML, "  /x:\n    get:\n      operationId: oursX\n")
        theirs = add_path(BASE_YAML, "  /x:\n    get:\n      operationId: theirsX\n")
        code, err, out = self.merge(ours, theirs)
        self.assertEqual(code, 2)
        self.assertIn("/x", err)
        self.assertIn("conteudo diferente", err)
        self.assertIsNone(out)

    def test_same_schema_name_with_different_content_is_refused(self):
        ours = add_schema(BASE_YAML, "    New:\n      type: object\n")
        theirs = add_schema(BASE_YAML, "    New:\n      type: string\n")
        code, err, out = self.merge(ours, theirs)
        self.assertEqual(code, 2)
        self.assertIsNone(out)

    def test_identical_addition_on_both_sides_is_not_duplicated(self):
        both = add_path(BASE_YAML, "  /same:\n    get:\n      operationId: same\n")
        code, err, out = self.merge(both, both)
        self.assertEqual(code, 0, err)
        self.assertEqual(out, both)
        self.assertEqual(out.count("/same:"), 1)

    def test_theirs_changing_an_existing_operation_is_refused(self):
        theirs = BASE_YAML.replace("operationId: getB", "operationId: renamed")
        code, err, out = self.merge(BASE_YAML, theirs)
        self.assertEqual(code, 2)
        self.assertIn("alterou", err)

    def test_theirs_removing_a_key_is_refused(self):
        theirs = BASE_YAML.replace("    B:\n      type: string\n", "")
        code, err, out = self.merge(BASE_YAML, theirs)
        self.assertEqual(code, 2)
        self.assertIn("removida", err)

    def test_conflict_markers_in_inputs_are_refused(self):
        code, err, out = self.merge("<<<<<<< HEAD\n" + BASE_YAML, BASE_YAML)
        self.assertEqual(code, 2)

    @unittest.skipUnless(REAL_OPENAPI.exists(), "contrato real ausente")
    def test_real_contract_theirs_added_last_path_and_schema(self):
        real = REAL_OPENAPI.read_bytes().decode()
        lines = real.split("\n")
        secs = mu._sections(lines)
        # base = real sem o ultimo path e sem o ultimo schema (o que o lado `theirs` acrescentou)
        def last_key(sec, indent):
            start, end, _ = secs[sec]
            i = max(i for i in range(start, end) if mu._is_content(lines[i]) and mu._indent(lines[i]) == indent)
            return i, end

        (ps, pe), (ss, se) = last_key("paths", 2), last_key("schemas", 4)
        base = "\n".join(lines[:ps] + lines[pe:ss] + lines[se:])
        self.assertLess(len(base), len(real))
        code, err, out = self.merge(base, real, base)
        self.assertEqual(code, 0, err)
        self.assertEqual(out, real)  # ours=base + acrescimos de theirs reconstroi o contrato real


class Cli(Tmp):
    def test_help_states_rust_is_out_of_scope(self):
        self.assertIn("Rust", mu.__doc__)
        self.assertIn("FORA DO ESCOPO", mu.__doc__)


if __name__ == "__main__":
    unittest.main()
