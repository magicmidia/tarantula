"""Provas de `check_parity.py` sobre os arquivos REAIS (OpenAPI, manifesto, 06-T4-cli.md); as regras isoladas estao em
`check_parity.py --autoteste`. Uso: `python -X utf8 -m unittest discover -s Tarantula-SERVER/tools -p "test_check_parity.py"`."""

import copy
import json
import subprocess
import sys
import unittest

import check_parity as cp


class SobreOsArquivosReais(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ops = cp.ler_operacoes(cp.OPENAPI.read_text(encoding="utf-8"))
        cls.manifesto = json.loads(cp.MANIFESTO.read_text(encoding="utf-8"))
        cls.doc = cp.DOC.read_text(encoding="utf-8")

    def test_o_manifesto_real_cobre_toda_a_openapi(self):
        self.assertGreater(len(self.ops), 250)  # o leitor de YAML nao pode achar so um pedaco
        self.assertEqual(cp.avaliar(self.ops, self.manifesto), {})

    def test_remover_uma_entrada_falha_com_exatamente_aquela_operacao(self):
        m = copy.deepcopy(self.manifesto)
        alvo = "listSites" if "listSites" in m["operations"] else next(iter(m["operations"]))
        del m["operations"][alvo]
        self.assertEqual(cp.avaliar(self.ops, m), {"sem_entrada": [alvo]})

    def test_uma_operacao_nova_na_openapi_falha(self):
        texto = cp.OPENAPI.read_text(encoding="utf-8")
        fantasma = texto.replace("\npaths:\n", "\npaths:\n  /fantasma:\n    get:\n      operationId: opFantasmaT7\n      x-service-access: role\n", 1)
        self.assertNotEqual(texto, fantasma)
        achados = cp.avaliar(cp.ler_operacoes(fantasma), self.manifesto)
        self.assertEqual(achados, {"sem_entrada": ["opFantasmaT7"]})

    def test_apagar_o_comando_de_uma_operacao_sem_isencao_falha(self):
        m = copy.deepcopy(self.manifesto)
        alvo = next(i for i, e in m["operations"].items() if "cli" in e and "tui" in e and i != "getOwnServiceToken" and i != "getCurrentIdentity")
        del m["operations"][alvo]["cli"]
        self.assertEqual(cp.avaliar(self.ops, m), {"sem_cli": [alvo]})

    def test_o_inventario_do_contrato_esta_em_dia_e_uma_celula_alterada_falha(self):
        self.assertEqual(cp.comparar_doc(self.doc, self.ops, self.manifesto), [])
        celula = "| `tarantula login` |"  # a linha do inventario (o texto solto fora dos marcadores nao conta)
        self.assertIn(celula, self.doc)
        self.assertTrue(cp.comparar_doc(self.doc.replace(celula, "| `tarantula entrar` |", 1), self.ops, self.manifesto))
        self.assertEqual(cp.comparar_doc(self.doc, self.ops, self.manifesto), [])  # restaurado

    def test_a_tabela_tem_uma_linha_por_operacao(self):
        linhas = [l for l in cp.tabela(self.ops, self.manifesto).splitlines() if l.startswith("| `")]
        self.assertEqual(len(linhas), len(self.ops))

    def test_manifesto_fora_do_formato_nao_avalia_nada(self):
        with self.assertRaises(cp.ErroFormato):
            cp.avaliar(self.ops, {"version": 2, "operations": {}, "exemptions": {}})

    def test_a_ferramenta_como_processo(self):
        base = [sys.executable, "-X", "utf8", str(cp.RAIZ / "tools" / "check_parity.py")]
        for args in (["--estrito"], ["--estrito", "--verificar-doc"], ["--autoteste"]):
            r = subprocess.run(base + args, capture_output=True, text=True, encoding="utf-8")
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
