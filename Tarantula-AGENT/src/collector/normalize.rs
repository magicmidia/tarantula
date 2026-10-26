//! Da saida bruta do equipamento ao texto normalizado. Tudo aqui e puro, linear no tamanho da
//! entrada e nunca entra em panico, qualquer que seja o conteudo (a saida e hostil).
//!
//! O terminal e emulado no minimo necessario: ANSI/CSI/OSC sao removidos sem nunca consumir uma
//! quebra de linha; `\r` volta o cursor ao inicio da linha e `\b` recua uma coluna (e assim que
//! `--More--` + `\r        \r` some da tela); os demais controles e os caracteres invisiveis ou de
//! direcao (Trojan Source) sao descartados; UTF-8 invalido vira U+FFFD.

use regex::Regex;

/// Limite de uma sequencia `ESC ] ...` / `ESC P ...` sem terminador: acima disso ela deixa de ser
/// consumida (o resto vira texto), para um ESC solto nao engolir a saida inteira.
const MAX_STRING_SEQUENCE: usize = 256;

/// Controle (tab inclusive) ou caractere invisivel/de direcao (Trojan Source).
pub(crate) fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{061C}'
                | '\u{2060}'..='\u{2064}'
        )
}

fn strip_ansi(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != 0x1b {
            out.push(bytes[i]);
            i += 1;
            continue;
        }
        i += 1;
        match bytes.get(i) {
            None => {}
            // Um ESC antes de um controle (LF inclusive) descarta so o ESC.
            Some(c) if *c < 0x20 && *c != 0x1b => {}
            Some(b'[') => {
                i += 1;
                while let Some(&c) = bytes.get(i) {
                    if c < 0x20 {
                        break;
                    }
                    i += 1;
                    if (0x40..=0x7e).contains(&c) {
                        break;
                    }
                }
            }
            Some(b']' | b'P' | b'X' | b'^' | b'_') => {
                i += 1;
                let start = i;
                while let Some(&c) = bytes.get(i) {
                    if c == 0x07 {
                        i += 1;
                        break;
                    }
                    if c == 0x1b && bytes.get(i + 1) == Some(&b'\\') {
                        i += 2;
                        break;
                    }
                    if c == b'\n' || i - start >= MAX_STRING_SEQUENCE {
                        break;
                    }
                    i += 1;
                }
            }
            Some(0x20..=0x2f) => {
                while bytes.get(i).is_some_and(|c| (0x20..=0x2f).contains(c)) {
                    i += 1;
                }
                if bytes.get(i).is_some_and(|c| *c >= 0x20) {
                    i += 1;
                }
            }
            Some(0x1b) => {}
            Some(_) => i += 1,
        }
    }
    out
}

/// Uma linha (sem `\n`) como o terminal a mostraria, sem espaco final removido.
fn render_line(line: &str) -> String {
    let line = line.trim_end_matches('\r');
    let mut cells: Vec<char> = Vec::with_capacity(line.len());
    let mut cursor = 0_usize;
    for c in line.chars() {
        match c {
            '\r' => cursor = 0,
            '\u{8}' => cursor = cursor.saturating_sub(1),
            c if c != '\t' && is_hidden(c) => {}
            c => {
                if let Some(cell) = cells.get_mut(cursor) {
                    *cell = c;
                } else {
                    cells.push(c);
                }
                cursor += 1;
            }
        }
    }
    cells.into_iter().collect()
}

/// Bytes -> linhas renderizadas. O ultimo elemento e a linha em andamento (vazio quando a saida
/// termina em `\n`); o chamador decide se e um prompt.
pub fn render(bytes: &[u8]) -> Vec<String> {
    let stripped = strip_ansi(bytes);
    String::from_utf8_lossy(&stripped)
        .split('\n')
        .map(render_line)
        .collect()
}

/// Ultima linha em andamento (sem `\n`), pronta para casar com um prompt.
pub(crate) fn render_tail(bytes: &[u8]) -> String {
    let stripped = strip_ansi(bytes);
    render_line(&String::from_utf8_lossy(&stripped))
}

/// Linhas renderizadas -> texto normalizado: espaco final removido, linhas volateis do modelo
/// ocultadas, linhas em branco das pontas descartadas, cada linha terminada em `\n`.
pub(crate) fn normalize_lines(lines: &[String], volatile: &[Regex]) -> String {
    let kept: Vec<&str> = lines
        .iter()
        .map(|line| line.trim_end_matches([' ', '\t']))
        .filter(|line| !volatile.iter().any(|pattern| pattern.is_match(line)))
        .collect();
    let first = kept.iter().position(|line| !line.is_empty());
    let last = kept.iter().rposition(|line| !line.is_empty());
    let mut out = String::new();
    if let (Some(first), Some(last)) = (first, last) {
        for line in &kept[first..=last] {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Normaliza um texto ja sem contexto de sessao (sem eco nem prompt). Idempotente:
/// `normalize_text(normalize_text(x)) == normalize_text(x)`.
pub fn normalize_text(bytes: &[u8], volatile: &[Regex]) -> String {
    normalize_lines(&render(bytes), volatile)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(bytes: &[u8]) -> String {
        normalize_text(bytes, &[])
    }

    #[test]
    fn line_endings_and_ansi_are_unified_but_newlines_survive() {
        assert_eq!(text(b"a\r\nb\nc\r\r\nd"), "a\nb\nc\nd\n");
        assert_eq!(
            text(b"\x1b[31mred\x1b[0m\r\n\x1b]0;title\x07ok\r\n"),
            "red\nok\n"
        );
        // ESC solto, CSI sem final e OSC sem terminador nao engolem a quebra de linha.
        assert_eq!(text(b"a\x1b\nb\x1b[12\nc\x1b]0;x\nd"), "a\nb\nc\nd\n");
    }

    #[test]
    fn carriage_return_and_backspace_overwrite_like_a_terminal() {
        assert_eq!(text(b"abc\rde\r\n"), "dec\n");
        assert_eq!(text(b"xx --More--\r           \rline\r\n"), "line\n");
        assert_eq!(text(b"ab\x08\x08cd\r\n"), "cd\n");
        assert_eq!(text(b"\x08\x08\x08ok\r\n"), "ok\n");
    }

    #[test]
    fn controls_hidden_and_invalid_utf8_are_dropped_or_replaced() {
        assert_eq!(text(b"a\x00b\x07c\x7fd\r\n"), "abcd\n");
        assert_eq!(text("a\u{202e}b\u{200b}c\r\n".as_bytes()), "abc\n");
        assert_eq!(text(b"ok\xff\xfe\r\n"), "ok\u{fffd}\u{fffd}\n");
        assert_eq!(text(b"a\tb\r\n"), "a\tb\n");
    }

    #[test]
    fn trailing_space_blank_edges_and_volatile_lines_go_away() {
        let volatile = [Regex::new("^! Last change").expect("regex")];
        let out = normalize_text(
            b"\r\n\r\nx  \r\n! Last change 1\r\n\r\ny\t\r\n\r\n",
            &volatile,
        );
        assert_eq!(out, "x\n\ny\n");
    }

    #[test]
    fn normalization_is_idempotent() {
        let volatile = [Regex::new("^! v").expect("regex")];
        let input = b"\x1b[1mhost\x1b[0m  \r\n! v 1\r\n\r\nab\x08c\rz\r\n\r\n";
        let once = normalize_text(input, &volatile);
        assert_eq!(normalize_text(once.as_bytes(), &volatile), once);
    }

    #[test]
    fn empty_and_all_blank_input_normalize_to_nothing() {
        assert_eq!(text(b""), "");
        assert_eq!(text(b"\r\n \r\n\x1b[0m"), "");
    }
}
