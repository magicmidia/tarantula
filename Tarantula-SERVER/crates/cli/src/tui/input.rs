//! Um campo de texto de uma linha (com ou sem mascara). O valor mascarado fica em `Zeroizing`, com capacidade
//! reservada para nao realocar enquanto se digita (uma realocacao deixaria uma copia nao zerada); `Debug` nao mostra
//! o conteudo. Sem area de transferencia (OSC 52 proibido) e sem historico.

use std::fmt;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use zeroize::Zeroizing;

/// Limite de caracteres de um campo; passar disso e ignorado (o SERVER tem os limites de verdade).
pub const MAX_CHARS: usize = 4096;
const RESERVE: usize = 512;

/// A colagem tinha mais de uma linha (um campo de uma linha nao a recebe).
#[derive(Debug, Eq, PartialEq)]
pub struct MultiLine;

pub struct Input {
    value: Zeroizing<String>,
    /// Posicao do cursor em caracteres (nao em bytes).
    cursor: usize,
    pub masked: bool,
}

impl fmt::Debug for Input {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // So o tamanho: nunca o valor (um campo mascarado e um segredo).
        write!(
            f,
            "Input({} caracteres, masked={})",
            self.len(),
            self.masked
        )
    }
}

impl Input {
    pub fn new(masked: bool) -> Self {
        Self {
            value: Zeroizing::new(String::with_capacity(RESERVE)),
            cursor: 0,
            masked,
        }
    }

    pub fn with_text(text: &str) -> Self {
        let mut input = Self::new(false);
        input.value.push_str(text);
        input.cursor = input.len();
        input
    }

    pub fn text(&self) -> &str {
        &self.value
    }

    pub fn len(&self) -> usize {
        self.value.chars().count()
    }

    pub fn is_empty(&self) -> bool {
        self.value.is_empty()
    }

    pub fn clear(&mut self) {
        self.value.clear();
        self.cursor = 0;
    }

    pub fn set(&mut self, text: &str) {
        self.clear();
        self.value.push_str(text);
        self.cursor = self.len();
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    fn byte_at(&self, chars: usize) -> usize {
        self.value
            .char_indices()
            .nth(chars)
            .map_or(self.value.len(), |(i, _)| i)
    }

    /// O que a tela mostra: o texto, ou um `*` por caractere quando mascarado (nunca o valor).
    pub fn shown(&self) -> String {
        if self.masked {
            "*".repeat(self.len())
        } else {
            self.value.clone().to_string()
        }
    }

    fn insert(&mut self, c: char) {
        if self.len() < MAX_CHARS {
            let at = self.byte_at(self.cursor);
            self.value.insert(at, c);
            self.cursor += 1;
        }
    }

    /// Texto colado (colagem delimitada do terminal): entra como TEXTO, nunca como teclas. Campo de uma linha: so um
    /// fim de linha no fim e aceito (e removido); com quebra no meio nada entra (o chamador avisa). Controle e ignorado.
    pub fn paste(&mut self, text: &str) -> Result<(), MultiLine> {
        let text = text
            .strip_suffix("\r\n")
            .or_else(|| text.strip_suffix('\n'))
            .or_else(|| text.strip_suffix('\r'))
            .unwrap_or(text);
        if text.contains(['\n', '\r']) {
            return Err(MultiLine);
        }
        for c in text.chars().filter(|c| !c.is_control()) {
            self.insert(c);
        }
        Ok(())
    }

    /// Trata uma tecla de edicao; `true` se a consumiu.
    pub fn handle(&mut self, key: &KeyEvent) -> bool {
        // Ctrl+Alt juntos e o AltGr de varios teclados (digita `@`, `\`, `{`...): a tecla e texto. Ctrl ou Alt
        // sozinhos sao atalhos, nunca texto.
        let both = key
            .modifiers
            .contains(KeyModifiers::CONTROL | KeyModifiers::ALT);
        let plain = both
            || !key
                .modifiers
                .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT);
        match key.code {
            KeyCode::Char(c) if plain && !c.is_control() => {
                self.insert(c);
                true
            }
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.clear();
                true
            }
            KeyCode::Backspace if self.cursor > 0 => {
                let at = self.byte_at(self.cursor - 1);
                self.value.remove(at);
                self.cursor -= 1;
                true
            }
            KeyCode::Delete if self.cursor < self.len() => {
                let at = self.byte_at(self.cursor);
                self.value.remove(at);
                true
            }
            KeyCode::Left if self.cursor > 0 => {
                self.cursor -= 1;
                true
            }
            KeyCode::Right if self.cursor < self.len() => {
                self.cursor += 1;
                true
            }
            KeyCode::Home => {
                self.cursor = 0;
                true
            }
            KeyCode::End => {
                self.cursor = self.len();
                true
            }
            KeyCode::Backspace | KeyCode::Delete | KeyCode::Left | KeyCode::Right => true,
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    #[test]
    fn editing_moves_the_cursor_by_characters_not_bytes() {
        let mut input = Input::new(false);
        for c in "açaí".chars() {
            assert!(input.handle(&key(KeyCode::Char(c))));
        }
        assert_eq!(input.text(), "açaí");
        input.handle(&key(KeyCode::Left));
        input.handle(&key(KeyCode::Backspace));
        assert_eq!(input.text(), "açí");
        input.handle(&key(KeyCode::Home));
        input.handle(&key(KeyCode::Delete));
        assert_eq!(input.text(), "çí");
    }

    #[test]
    fn a_masked_input_never_shows_or_debugs_its_value() {
        let mut input = Input::new(true);
        for c in "hunter2-planted".chars() {
            input.handle(&key(KeyCode::Char(c)));
        }
        assert_eq!(input.shown(), "*".repeat(15));
        assert!(!format!("{input:?}").contains("hunter2"));
        assert_eq!(input.text(), "hunter2-planted");
    }

    #[test]
    fn altgr_types_text_but_ctrl_or_alt_alone_are_shortcuts() {
        let mut input = Input::new(false);
        let altgr = KeyModifiers::CONTROL | KeyModifiers::ALT;
        assert!(input.handle(&KeyEvent::new(KeyCode::Char('@'), altgr)));
        assert!(!input.handle(&KeyEvent::new(KeyCode::Char('x'), KeyModifiers::ALT)));
        assert_eq!(input.text(), "@");
    }

    #[test]
    fn a_paste_is_text_never_keys_and_a_second_line_is_refused() {
        let mut input = Input::new(true);
        input.paste("senha-planted\n").unwrap();
        assert_eq!(
            input.text(),
            "senha-planted",
            "o fim de linha final não entra"
        );
        let before = input.text().to_owned();
        assert_eq!(
            input.paste("-----BEGIN KEY-----\nabc\n-----END-----\n"),
            Err(MultiLine)
        );
        assert_eq!(input.text(), before, "com quebra no meio nada entra");
        input.paste("a\u{1b}[2Jb\u{7}").unwrap();
        assert!(input.text().ends_with("a[2Jb"), "{}", input.text());
        assert!(!input.text().chars().any(char::is_control));
    }

    #[test]
    fn control_characters_are_not_typed_and_ctrl_u_clears() {
        let mut input = Input::new(false);
        input.handle(&key(KeyCode::Char('a')));
        assert!(!input.handle(&KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)));
        assert!(!input.handle(&key(KeyCode::Char('\u{1b}'))));
        assert_eq!(input.text(), "a");
        input.handle(&KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        assert!(input.is_empty());
    }
}
