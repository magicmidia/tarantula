//! Texto seguro para o terminal e o tema (cor, ASCII, alto contraste). Tudo que vem do SERVER ou do equipamento passa
//! por `safe` antes de virar celula, e `scrub` e a ultima barreira: nenhuma celula do *buffer* sai com ESC ou controle,
//! seja qual for o caminho que a levou la (regra 9 do CONTRATO-CLI).

use ratatui_core::{
    buffer::Buffer,
    style::{Color, Modifier, Style},
};
use tarantula_api_client::sanitize_for_terminal;

/// Remove ESC, C0/C1, sequencias CSI/OSC/DCS e bidi (o mesmo sanitizador da CLI e do `api-client`).
pub fn safe(text: &str) -> String {
    sanitize_for_terminal(text)
}

/// A ultima barreira antes do terminal: toda celula cujo simbolo mude ao ser sanitizado e reescrita com o resultado
/// (ou com um espaco). Idempotente; custa uma passada sobre o *buffer* (80x24 a centenas de celulas por quadro).
pub fn scrub(buffer: &mut Buffer) {
    for cell in &mut buffer.content {
        let symbol = cell.symbol();
        let clean = sanitize_for_terminal(symbol);
        if clean != symbol {
            cell.set_symbol(if clean.is_empty() { " " } else { &clean });
        }
    }
}

/// Tema ASCII: troca os poucos caracteres de desenho que a TUI usa fora do ASCII (separador, reticencias, setas)
/// por equivalentes ASCII; as letras acentuadas do portugues ficam (so a caixa depende da fonte do console).
pub fn ascii_fold(buffer: &mut Buffer) {
    for cell in &mut buffer.content {
        let folded = match cell.symbol() {
            "·" | "│" | "─" => "|",
            "…" => "~",
            "↑" => "^",
            "↓" => "v",
            "←" => "<",
            "→" => ">",
            "—" => "-",
            _ => continue,
        };
        cell.set_symbol(folded);
    }
}

/// Os rotulos de estado que a CLI e a TUI usam (regra 10: o estado nunca e so cor).
pub const LABELS: [&str; 7] = [
    "[OK]",
    "[ALERTA]",
    "[CRIT]",
    "[FALHA]",
    "[INCERTO]",
    "[PAUSADO]",
    "[REVOGADO]",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Theme {
    /// Caixas e setas Unicode; senao ASCII puro (conhost sem fonte adequada, `TERM=linux`, terminal desconhecido).
    pub unicode: bool,
    /// Cor ANSI indexada (16 cores); `NO_COLOR` e `--no-color` desligam toda cor (o estado continua legivel).
    pub color: bool,
    /// Sem cinza-escuro nem texto esmaecido: so o par padrao do terminal e negrito/inverso.
    pub high_contrast: bool,
}

impl Theme {
    pub const PLAIN: Self = Self {
        unicode: true,
        color: false,
        high_contrast: false,
    };

    /// `var` le o ambiente (injetavel nos testes). `no_color_flag` e o `--no-color`.
    pub fn from_env(no_color_flag: bool, var: &dyn Fn(&str) -> Option<String>) -> Self {
        let set = |name: &str| var(name).is_some_and(|v| !v.is_empty());
        let term = var("TERM").unwrap_or_default();
        // Windows sem Windows Terminal e sem `TERM` (conhost) e `TERM=linux`/`vt100`/`dumb`: sem caixa Unicode.
        let console_without_unicode =
            (cfg!(windows) && var("WT_SESSION").is_none() && term.is_empty())
                || matches!(
                    term.as_str(),
                    "linux" | "dumb" | "vt100" | "vt220" | "unknown"
                );
        Self {
            unicode: !set("TARANTULA_ASCII") && !console_without_unicode,
            color: !no_color_flag && !set("NO_COLOR") && term != "dumb",
            high_contrast: set("TARANTULA_HIGH_CONTRAST"),
        }
    }

    fn fg(self, color: Color) -> Style {
        if self.color {
            Style::new().fg(color)
        } else {
            Style::new()
        }
    }

    /// Texto normal.
    pub fn base(self) -> Style {
        Style::new()
    }

    /// Texto secundario: cinza-escuro, a menos que o alto contraste o proiba.
    pub fn dim(self) -> Style {
        if self.color && !self.high_contrast {
            Style::new().fg(Color::DarkGray)
        } else {
            Style::new()
        }
    }

    pub fn bold(self) -> Style {
        Style::new().add_modifier(Modifier::BOLD)
    }

    /// A linha selecionada: preto sobre branco comum (par fixo, indices 0 e 7: `Color::Gray`, nao o branco brilhante
    /// `Color::White` = 15), ou inverso sem cor.
    pub fn selected(self) -> Style {
        if self.color {
            Style::new().fg(Color::Black).bg(Color::Gray)
        } else {
            Style::new().add_modifier(Modifier::REVERSED)
        }
    }

    /// A barra de cima: branco comum sobre azul (indices 7 e 4), ou inverso sem cor.
    pub fn bar(self) -> Style {
        if self.color {
            Style::new().fg(Color::Gray).bg(Color::Blue)
        } else {
            Style::new().add_modifier(Modifier::REVERSED)
        }
    }

    pub fn error(self) -> Style {
        self.fg(Color::Red).add_modifier(Modifier::BOLD)
    }

    /// O estilo de um texto que carrega um rotulo de estado; a cor so reforca o rotulo.
    pub fn for_text(self, text: &str) -> Style {
        if text.contains("[OK]") {
            self.fg(Color::Green)
        } else if text.contains("[ALERTA]") || text.contains("[INCERTO]") {
            self.fg(Color::Yellow)
        } else if text.contains("[CRIT]") || text.contains("[FALHA]") || text.contains("[REVOGADO]")
        {
            self.error()
        } else {
            self.base()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrub_removes_every_control_a_widget_might_have_let_through() {
        // O `ratatui` ja descarta controle em `set_string`; o perigo e um widget (ou um bug) escrever o simbolo
        // direto na celula: e isso que a ultima barreira cobre.
        let mut buffer = Buffer::empty(ratatui_core::layout::Rect::new(0, 0, 40, 1));
        buffer[(0, 0)].set_symbol("\u{1b}[2J");
        buffer[(1, 0)].set_symbol("\u{1b}]52;c;ZXZpbA==\u{7}");
        buffer[(2, 0)].set_symbol("\u{202e}");
        assert!(
            buffer.content.iter().any(|c| c.symbol().contains('\u{1b}')),
            "controle positivo: o texto cru entra na celula"
        );
        scrub(&mut buffer);
        for cell in &buffer.content {
            assert!(
                !cell.symbol().chars().any(char::is_control),
                "{:?}",
                cell.symbol()
            );
        }
    }

    #[test]
    fn the_theme_follows_no_color_and_the_terminal_kind() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == name)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        let theme = Theme::from_env(
            false,
            &env(&[("TERM", "xterm-256color"), ("WT_SESSION", "x")]),
        );
        assert!(theme.color && theme.unicode && !theme.high_contrast);
        let theme = Theme::from_env(false, &env(&[("TERM", "xterm"), ("NO_COLOR", "1")]));
        assert!(!theme.color && theme.unicode);
        let theme = Theme::from_env(true, &env(&[("TERM", "xterm")]));
        assert!(!theme.color);
        let theme = Theme::from_env(false, &env(&[("TERM", "linux")]));
        assert!(!theme.unicode, "TERM=linux é console sem caixa Unicode");
        let theme = Theme::from_env(
            false,
            &env(&[("TERM", "xterm"), ("TARANTULA_HIGH_CONTRAST", "1")]),
        );
        assert!(theme.high_contrast);
        assert_eq!(theme.dim(), Style::new(), "alto contraste não esmaece");
    }

    #[test]
    fn the_documented_color_pairs_are_the_indexed_ones() {
        let colored = Theme {
            color: true,
            ..Theme::PLAIN
        };
        // Indices ANSI 0/7 e 7/4 (o `Color::White` do ratatui e o 15, branco brilhante: nao e o do documento).
        let selected = colored.selected();
        assert_eq!(
            (selected.fg, selected.bg),
            (Some(Color::Black), Some(Color::Gray))
        );
        let bar = colored.bar();
        assert_eq!((bar.fg, bar.bg), (Some(Color::Gray), Some(Color::Blue)));
    }

    #[test]
    fn a_state_label_keeps_its_text_even_without_color() {
        for label in LABELS {
            assert!(
                Theme::PLAIN.for_text(label).fg.is_none(),
                "{label}: sem cor com NO_COLOR"
            );
        }
        let colored = Theme {
            color: true,
            ..Theme::PLAIN
        };
        assert_ne!(colored.for_text("failed [FALHA]"), Style::new());
    }
}
