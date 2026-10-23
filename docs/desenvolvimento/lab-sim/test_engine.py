"""Autoteste do motor de personas e do IAC do Telnet (sem contêiner; só biblioteca padrão).

Executar: python -X utf8 -B docs/desenvolvimento/lab-sim/test_engine.py
Cobre o que o teste de fumaça não isola bem: paginação e 'q', posição do '^', modo, pipes, enable, IAC.
"""
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE / "personas"))
import engine  # noqa: E402
import telnet_server  # noqa: E402

FIXTURES = HERE / "fixtures"
SECRET = {"TSIM_USER": "tsim", "TSIM_PASSWORD": "senha-teste", "TSIM_ENABLE_PASSWORD": "enable-teste"}


class FakeIO:
    def __init__(self, lines):
        self.lines = list(lines)
        self.out = []

    def readline(self):
        return self.lines.pop(0) if self.lines else None

    def write(self, text):
        self.out.append(text)

    @property
    def text(self):
        return "".join(self.out)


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
        self.assertEqual(io_.text.count("--More--\n"), expected_markers)
        self.assertEqual(io_.text.replace("--More--\n", ""), "".join(lines))

    def test_q_stops_paged_output(self):
        persona = engine.Persona(FIXTURES / "cisco-ios", SECRET)
        session_obj = engine.Session(persona, FakeIO(["q"]))
        session_obj.page = 2
        session_obj.emit("a\nb\nc\nd\n")
        self.assertEqual(session_obj.io.text, "a\nb\n--More--\n")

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
