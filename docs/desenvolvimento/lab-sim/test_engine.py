"""Autoteste do motor de personas e do IAC do Telnet (sem contêiner; só biblioteca padrão).

Executar: python -X utf8 -B docs/desenvolvimento/lab-sim/test_engine.py
Cobre o que o teste de fumaça não isola bem: paginação e 'q', posição do '^', modo, pipes, enable, IAC.
"""
import io
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "personas"))
sys.path.insert(0, str(HERE))
import engine  # noqa: E402
import lab_sim  # noqa: E402
import snmp_passpersist  # noqa: E402
import telnet_server  # noqa: E402

FIXTURES = HERE / "fixtures"
SECRET = {"TSIM_USER": "tsim", "TSIM_PASSWORD": "senha-teste", "TSIM_ENABLE_PASSWORD": "enable-teste"}


class FakeIO:
    def __init__(self, lines):
        self.lines = list(lines)
        self.out = []

    def readline(self):
        return self.lines.pop(0) if self.lines else None

    def read_key(self):
        """A tecla de página: o primeiro caractere da próxima entrada (uma linha vazia é o Enter)."""
        line = self.readline()
        return None if line is None else (line[:1] or "\n")

    def write(self, text):
        self.out.append(text)

    @property
    def text(self):
        return "".join(self.out)


def paged(marker):
    """O que a persona escreve no lugar de cada página: o marcador SEM fim de linha e o apagamento dele (CR, espaços, CR)."""
    return marker + "\r" + " " * len(marker) + "\r"


def session(fixture, lines, login=False):
    io_ = FakeIO(lines)
    engine.Session(engine.Persona(FIXTURES / fixture, SECRET), io_, login=login).run()
    return io_.text


class EngineTests(unittest.TestCase):
    def test_paging_inserts_marker_per_full_page_and_consumes_one_line_each(self):
        persona = engine.Persona(FIXTURES / "cisco-ios", SECRET)
        persona.page = 24
        lines = (FIXTURES / "cisco-ios" / "show-interfaces.txt").read_text(encoding="utf-8").splitlines(keepends=True)
        io_ = FakeIO([""] * 5)
        engine.Session(persona, io_).emit("".join(lines))
        expected_markers = (len(lines) - 1) // 24
        self.assertEqual(io_.text.count(paged("--More--")), expected_markers)
        self.assertEqual(io_.text.replace(paged("--More--"), ""), "".join(lines))

    def test_q_stops_paged_output(self):
        persona = engine.Persona(FIXTURES / "cisco-ios", SECRET)
        session_obj = engine.Session(persona, FakeIO(["q"]))
        session_obj.page = 2
        session_obj.emit("a\nb\nc\nd\n")
        self.assertEqual(session_obj.io.text, "a\nb\n" + paged("--More--"))

    def test_cisco_caret_points_to_first_unknown_token_after_prefix(self):
        out = session("cisco-ios", ["show foo", "exit"])
        self.assertIn(" " * len("SIM-IOS-01> ") + "^\n% Invalid input detected at '^' marker.\n", out)

    def test_show_running_config_is_invalid_in_user_mode(self):
        out = session("cisco-ios", ["show running-config", "exit"])
        self.assertIn("% Invalid input detected", out)
        self.assertNotIn("hostname SIM-IOS-01", out)

    def test_terminal_length_zero_disables_paging_and_bad_argument_is_invalid(self):
        out = session("cisco-ios", ["terminal length x", "terminal length 0", "exit"])
        self.assertEqual(out.count("% Invalid input detected"), 1)

    def test_enable_wrong_password_is_denied_and_right_one_reaches_priv(self):
        denied = session("cisco-ios", ["enable", "errada", "show running-config", "exit"])
        self.assertIn("% Access denied", denied)
        self.assertNotIn("hostname SIM-IOS-01", denied)
        granted = session("cisco-ios", ["enable", "enable-teste", "show running-config", "exit"])
        self.assertIn("hostname SIM-IOS-01", granted)

    def test_pipe_display_set_and_unknown_pipe(self):
        ok = session("junos", ["show configuration | display set", "exit"])
        self.assertIn("set system host-name SIM-JNPR-01", ok)
        bad = session("junos", ["show configuration | xml", "exit"])
        self.assertIn("unknown command.", bad)

    def test_mikrotik_error_names_the_first_word(self):
        out = session("mikrotik", ["/foo bar", "/quit"])
        self.assertIn("bad command name /foo (line 1 column 1)", out)

    def test_telnet_login_has_three_attempts(self):
        out = session("cisco-ios", ["x", "y", "x", "y", "x", "y"], login=True)
        self.assertEqual(out.count("% Login invalid"), 3)
        self.assertIn("% Bad passwords", out)


def page_lines(fixture, name):
    """Quantas linhas de paginação (marcador) a fixture produz com page_size 24, sem contar a primeira página."""
    text = (FIXTURES / fixture / name).read_text(encoding="utf-8")
    return (len(text.splitlines()) - 1) // 24


class VendorTests(unittest.TestCase):
    def test_aoscx_caret_and_message_name_the_unknown_token(self):
        out = session("aruba-aoscx", ["show foo", "exit"])
        self.assertIn(" " * (len("SIM-CX-01# ") + len("show ")) + "^\n% Invalid input: 'foo'\n", out)

    def test_aoscx_running_config_pages_with_more_marker(self):
        n = page_lines("aruba-aoscx", "running-config.txt")
        self.assertGreater(n, 0, "a fixture precisa ter mais de uma página para testar a paginação")
        out = session("aruba-aoscx", ["show running-config"] + [""] * n + ["exit"])
        self.assertEqual(out.count(paged("--More--")), n)
        self.assertIn("hostname SIM-CX-01", out)

    def test_procurve_enable_grants_priv_and_pages_with_dash_more(self):
        n = page_lines("aruba-os-switch", "running-config.txt")
        out = session("aruba-os-switch", ["enable", "enable-teste", "show running-config"] + [""] * n + ["exit"])
        self.assertEqual(out.count(paged("-- MORE --")), n)
        self.assertIn('hostname "SIM-ASW-01"', out)

    def test_procurve_wrong_enable_is_denied_and_user_mode_has_no_config(self):
        out = session("aruba-os-switch", ["enable", "errada", "show running-config", "exit"])
        self.assertIn("% Access denied", out)
        self.assertNotIn('hostname "SIM-ASW-01"', out)

    def test_vrp_system_view_changes_prompt_and_return_goes_back(self):
        out = session("huawei-vrp", ["system-view", "display version", "return", "quit"])
        self.assertEqual(out.count("[SIM-VRP-01]"), 2)  # após system-view e antes do return
        self.assertEqual(out.count("<SIM-VRP-01>"), 2)  # prompt inicial e depois do return
        self.assertIn("Huawei Versatile Routing Platform Software", out)

    def test_vrp_quit_in_config_leaves_config_but_quit_in_user_view_ends_session(self):
        out = session("huawei-vrp", ["system-view", "quit", "display version", "quit", "display version"])
        self.assertEqual(out.count("Huawei Versatile Routing Platform Software"), 1)  # só depois do quit do modo config

    def test_vrp_system_view_is_invalid_inside_config_mode(self):
        out = session("huawei-vrp", ["system-view", "system-view", "quit"])
        self.assertEqual(out.count("Error: Unrecognized command found at '^' position."), 1)

    def test_vrp_current_configuration_pages_with_more_marker(self):
        n = page_lines("huawei-vrp", "current-configuration.txt")
        self.assertGreater(n, 0)
        out = session("huawei-vrp", ["display current-configuration"] + [""] * n + ["quit"])
        self.assertEqual(out.count(paged("---- More ----")), n)
        self.assertIn("sysname SIM-VRP-01", out)


class PagerKeyTests(unittest.TestCase):
    """O marcador de página fica como a linha em andamento e UMA tecla (sem fim de linha) avança, como no equipamento real
    e como o AGENT faz (`send_key`): o defeito era a persona escrever o marcador com quebra e esperar uma LINHA, o que
    travava o motor do AGENT em `step_timeout` (huawei.vrp pelo caminho de job)."""

    def run_bytes(self, fixture, data):
        out = io.BytesIO()
        engine.Session(engine.Persona(FIXTURES / fixture, SECRET), engine.LineIO(io.BytesIO(data), out)).run()
        return out.getvalue().decode("utf-8")

    def test_the_marker_has_no_line_break_and_a_bare_space_advances_every_page(self):
        n = page_lines("huawei-vrp", "current-configuration.txt")
        self.assertGreater(n, 1)
        out = self.run_bytes("huawei-vrp", b"display current-configuration\n" + b" " * n + b"quit\n")
        self.assertEqual(out.count(paged("---- More ----")), n)
        self.assertNotIn("---- More ----\n", out)  # nenhuma quebra depois do marcador
        self.assertIn("sysname SIM-VRP-01", out)
        last = (FIXTURES / "huawei-vrp" / "current-configuration.txt").read_text(encoding="utf-8").splitlines()[-1]
        self.assertIn(last, out)  # a ultima pagina chegou: nenhuma tecla foi engolida como linha de comando
        self.assertEqual(out.count("<SIM-VRP-01>"), 2)  # so o prompt inicial e o de depois do comando (sem prompt extra)

    def test_q_as_a_bare_key_stops_the_output_and_the_session_goes_on(self):
        full = (FIXTURES / "huawei-vrp" / "current-configuration.txt").read_text(encoding="utf-8")
        out = self.run_bytes("huawei-vrp", b"display current-configuration\nq" + b"quit\n")
        self.assertEqual(out.count(paged("---- More ----")), 1)
        self.assertNotIn(full.splitlines()[-1], out)  # parou na primeira pagina
        self.assertIn(full.splitlines()[0], out)

    def test_the_telnet_key_is_one_byte_and_crlf_counts_as_one_key(self):
        io_ = telnet_server.TelnetIO(FakeSocket(b" " + bytes([255, 251, 1]) + b"q" + b"\r\n" + b"x"))
        self.assertEqual(io_.read_key(), " ")
        self.assertEqual(io_.read_key(), "q")  # a negociacao entre as teclas e recusada, nao vira tecla
        self.assertEqual(io_.read_key(), "\r")
        self.assertEqual(io_.read_key(), "x")  # o LF depois do CR foi consumido junto
        self.assertIsNone(io_.read_key())


class WritePersonaTests(unittest.TestCase):
    """Persona de ESCRITA de laboratório (`lab-write-ios`, rótulo lab): muta o estado e o mostra depois."""

    def persona(self, state_file=None):
        return engine.Persona(FIXTURES / "lab-write-ios", SECRET, state_file)

    def run_on(self, persona, lines):
        io_ = FakeIO(lines)
        engine.Session(persona, io_).run()
        return io_.text

    def test_the_change_is_applied_and_read_back_in_the_same_and_in_the_next_session(self):
        persona = self.persona()
        before = self.run_on(persona, ["show running-config", "exit"])
        self.assertNotIn("vlan 10", before)
        out = self.run_on(persona, ["configure terminal", "vlan 10", "name USUARIOS", "end", "show running-config", "exit"])
        self.assertIn("vlan 10\n name USUARIOS\n!\nend\n", out)
        self.assertIn("LAB-WRITE-01(config-vlan)# ", out)  # os prompts de cada modo
        after = self.run_on(persona, ["show running-config", "exit"])  # outra sessão, mesmo processo (Telnet)
        self.assertIn("vlan 10\n name USUARIOS\n", after)
        self.assertEqual(after.count("hostname LAB-WRITE-01"), 1)

    def test_an_invalid_command_is_rejected_with_the_error_pattern_and_changes_nothing(self):
        persona = self.persona()
        out = self.run_on(persona, ["configure terminal", "vlan 5000", "vlan abc", "bogus", "vlan", "end", "exit"])
        self.assertEqual(out.count("% Invalid input detected at '^' marker."), 3)
        self.assertEqual(out.count("% Incomplete command."), 1)
        self.assertEqual(persona.vlans, {})
        self.assertNotIn("vlan 5000", self.run_on(persona, ["show running-config", "exit"]))

    def test_a_reserved_vlan_is_rejected_by_the_device_and_a_neighbouring_one_is_accepted(self):
        persona = self.persona()
        out = self.run_on(persona, ["configure terminal", "vlan 1002", "end", "exit"])  # `end` em modo config
        self.assertEqual(out.count("% Invalid input detected at '^' marker."), 1)
        self.assertEqual(persona.vlans, {})
        self.run_on(persona, ["configure terminal", "vlan 1006", "end", "exit"])  # controle positivo
        self.assertEqual(persona.vlans, {1006: "VLAN1006"})

    def test_name_outside_a_vlan_and_a_bad_name_are_invalid(self):
        persona = self.persona()
        out = self.run_on(persona, ["configure terminal", "name X", "vlan 20", "name bad name", "name ok;rm", "end", "exit"])
        self.assertEqual(out.count("% Invalid input detected"), 3)
        self.assertEqual(persona.vlans, {20: "VLAN0020"})

    def test_a_write_command_does_not_exist_outside_the_config_mode(self):
        persona = self.persona()
        out = self.run_on(persona, ["vlan 30", "exit"])
        self.assertIn("% Invalid input detected", out)
        self.assertEqual(persona.vlans, {})

    def test_the_cisco_write_persona_answers_with_ios_warnings_that_change_nothing(self):
        persona = engine.Persona(FIXTURES / "cisco-ios-write", SECRET)
        persona.secret = {**SECRET, "TSIM_ENABLE_PASSWORD": "x"}
        out = self.run_on(persona, ["enable", "x", "configure terminal", "vlan 3001", "vlan 3002", "name ALVO", "end", "exit"])
        self.assertIn("VTP VLAN configuration not allowed when device is in CLIENT mode.\n", out)
        self.assertIn("%Default VLAN 1 may not have its name changed.\n", out)
        self.assertEqual(persona.vlans, {3002: "VLAN3002"})  # 3001 nem abriu; 3002 abriu mas o nome não mudou

    def test_drop_after_apply_closes_the_session_after_mutating_without_answering(self):
        persona = self.persona()
        out = self.run_on(persona, ["configure terminal", "vlan 4090", "name NUNCA-LIDO", "end", "exit"])
        self.assertTrue(out.endswith("LAB-WRITE-01(config)# "), out)  # o último prompt é o de antes do comando
        self.assertEqual(persona.vlans, {4090: "VLAN4090"})  # aplicou, e o cliente não soube
        self.assertNotIn("NUNCA-LIDO", persona.vlans.values())

    def test_the_state_file_carries_the_change_to_another_process_ssh(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            state = str(Path(tmp) / "state.json")
            self.run_on(self.persona(state), ["configure terminal", "vlan 40", "name SSH40", "end", "exit"])
            fresh = self.run_on(self.persona(state), ["show running-config", "exit"])  # processo novo
            self.assertIn("vlan 40\n name SSH40\n", fresh)
            self.assertNotIn("vlan 40", self.run_on(self.persona(), ["show running-config", "exit"]))  # sem arquivo, sem estado


class LldpPersistTests(unittest.TestCase):
    """A lldpRemTable da persona traz os subtipos (colunas 4 e 6) que um equipamento real sempre traz."""

    def rows(self, fixture):
        return dict(snmp_passpersist.build(FIXTURES / fixture))

    def test_every_neighbor_has_chassis_and_port_subtypes(self):
        for fixture in ("snmp", "snmp-aruba", "snmp-huawei", "snmp-lldp-a", "snmp-lldp-b"):
            rows = self.rows(fixture)
            columns = {}
            for key in rows:
                if key[:len(snmp_passpersist.LLDP_REM)] == snmp_passpersist.LLDP_REM:
                    columns.setdefault(key[len(snmp_passpersist.LLDP_REM)], 0)
                    columns[key[len(snmp_passpersist.LLDP_REM)]] += 1
            self.assertEqual(sorted(columns), [4, 5, 6, 7, 8, 9], fixture)
            self.assertEqual(len(set(columns.values())), 1, fixture)  # todas as colunas têm o mesmo número de linhas

    def test_the_subtype_values_default_to_local_and_interface_name_and_can_be_set(self):
        rows = self.rows("snmp-lldp-a")
        key = (0, 1, 1)
        self.assertEqual(rows[snmp_passpersist.LLDP_REM + (4,) + key], ("INTEGER", 7))
        self.assertEqual(rows[snmp_passpersist.LLDP_REM + (6,) + key], ("INTEGER", 5))
        self.assertEqual(rows[snmp_passpersist.LLDP_REM + (9,) + key], ("STRING", "LAB-LLDP-B"))

    def test_the_pair_is_bilateral_a_sees_b_and_b_sees_a(self):
        a, b = self.rows("snmp-lldp-a"), self.rows("snmp-lldp-b")
        names = lambda rows: {v for k, (_, v) in rows.items() if k[len(snmp_passpersist.LLDP_REM)] == 9}
        self.assertEqual(names(a), {"LAB-LLDP-B"})
        self.assertEqual(names(b), {"LAB-LLDP-A"})
        for fixture, other in (("snmp-lldp-a", "LAB-LLDP-B"), ("snmp-lldp-b", "LAB-LLDP-A")):
            system = json.loads((FIXTURES / fixture / "system.json").read_text(encoding="utf-8"))
            self.assertNotEqual(system["sysName"], other)


class FixtureRegistryTests(unittest.TestCase):
    def test_every_file_named_by_a_manifest_exists(self):
        for manifest in sorted(FIXTURES.glob("*/manifest.json")):
            data = json.loads(manifest.read_text(encoding="utf-8"))
            names = [data["banner"]]
            for cmd in data["commands"]:
                names += [cmd["file"]] if "file" in cmd else []
                names += list(cmd.get("pipes", {}).values())
            for name in names:
                self.assertTrue((manifest.parent / name).is_file(), f"{manifest.parent.name}/{name}")

    def test_every_mode_used_by_a_command_has_a_prompt(self):
        for manifest in sorted(FIXTURES.glob("*/manifest.json")):
            data = json.loads(manifest.read_text(encoding="utf-8"))
            used = {m for cmd in data["commands"] for m in cmd.get("modes", [])}
            used |= {cmd["to"] for cmd in data["commands"] if cmd["action"] == "mode"}
            for mode in used:
                self.assertIn(mode, data["prompts"], f"{manifest.parent.name}: modo {mode} sem prompt")

    def test_every_persona_points_to_an_existing_fixture_and_unique_loopback_port(self):
        ports = [p["host_port"] for p in lab_sim.PERSONAS]
        self.assertEqual(len(ports), len(set(ports)), "portas duplicadas")
        for p in lab_sim.PERSONAS:
            self.assertTrue((FIXTURES / p["fixture"]).is_dir(), p["name"])
            self.assertTrue(16000 <= p["host_port"] <= 16999 and p["host_port"] not in lab_sim.RESERVED, p["name"])
            self.assertTrue(p["name"].startswith(lab_sim.PREFIX), p["name"])


class FakeSocket:
    def __init__(self, data):
        self.data = bytearray(data)
        self.sent = bytearray()

    def recv(self, n):
        chunk = bytes(self.data[:n])
        del self.data[:n]
        return chunk

    def sendall(self, data):
        self.sent.extend(data)


class TelnetIOTests(unittest.TestCase):
    def test_negotiation_is_refused_and_iac_iac_is_literal(self):
        sock = FakeSocket(bytes([255, 251, 1]) + b"ab" + bytes([255, 255]) + b"c" + bytes([255, 253, 3]) +
                          b"\r\n")
        line = telnet_server.TelnetIO(sock).readline()
        # IAC IAC vira um byte 0xFF (não é comando); como não é UTF-8 válido, decodifica para U+FFFD.
        self.assertEqual(line, "ab�c")
        self.assertEqual(bytes(sock.sent), bytes([255, 254, 1, 255, 252, 3]))  # DONT 1 e WONT 3

    def test_subnegotiation_is_skipped_and_crlf_is_line_end(self):
        sock = FakeSocket(bytes([255, 250, 24, 0, 255, 240]) + b"show\r\n")
        self.assertEqual(telnet_server.TelnetIO(sock).readline(), "show")

    def test_write_converts_lf_to_crlf(self):
        sock = FakeSocket(b"")
        telnet_server.TelnetIO(sock).write("a\nb\n")
        self.assertEqual(bytes(sock.sent), b"a\r\nb\r\n")


if __name__ == "__main__":
    unittest.main(verbosity=2)
