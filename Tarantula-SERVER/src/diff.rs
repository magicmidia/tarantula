//! Motor de diff de texto (03-T15). Puro: sem banco, sem relogio global, sem E/S. A API
//! (`diff_api`) e o futuro armazenamento de versoes (03-T12) usam esta mesma funcao.
//!
//! Decisoes (ver CONTRATO-OND-03, secao Diff):
//! - a unidade e a LINHA; `\n` e `\r\n` terminam linha (a diferenca so de fim de linha nao aparece
//!   como mudanca, mas `line_endings` a informa); um `\r` solto e conteudo da linha;
//! - a falta de quebra na ultima linha COUNTA como diferenca (`"a"` x `"a\n"`), como no patch
//!   unificado (`\ No newline at end of file`);
//! - linhas volateis (regex do modelo, tempo linear) saem das DUAS entradas antes da comparacao:
//!   numeros de linha, hunks, contadores e patch referem-se ao texto filtrado, e `hidden` diz
//!   quantas linhas sairam de cada lado;
//! - estouro de tamanho ou de orcamento de tempo e ERRO (`TooLarge`), nunca um diff parcial
//!   apresentado como completo: `similar` cai para um diff correto porem nao minimo quando o prazo
//!   vence, e este modulo recusa o resultado nesse caso;
//! - a saida escapa todo caractere de controle, de direcao, de largura zero e de "tag" como
//!   `\u{..}` (`tarantula_device_model::printable`); `display_escaped` avisa que o texto mostrado
//!   (e o patch) deixou de ser byte a byte igual ao original.

use std::time::{Duration, Instant};

use serde::Serialize;
use similar::{Algorithm, DiffOp, DiffTag, capture_diff_slices_deadline, group_diff_ops};
use tarantula_device_model::{limits::MAX_VOLATILE_LINES, pattern, printable};

/// Bytes de cada lado.
pub const MAX_SIDE_BYTES: usize = 2 * 1024 * 1024;
/// Linhas de cada lado (antes de ocultar as volateis).
pub const MAX_LINES: usize = 50_000;
pub const DEFAULT_CONTEXT: usize = 3;
pub const MAX_CONTEXT: usize = 100;
/// O mesmo teto das linhas volateis de um modelo.
pub const MAX_PATTERNS: usize = MAX_VOLATILE_LINES;
/// Orcamento de tempo da comparacao inteira (divisao, filtro, algoritmo).
pub const DEFAULT_BUDGET: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Overrun {
    Bytes,
    Lines,
    Time,
}

#[derive(Debug, Eq, PartialEq)]
pub enum DiffError {
    TooLarge(Overrun),
    ContextOutOfRange,
    TooManyPatterns,
    /// `code` e o codigo estavel de `tarantula_device_model::pattern::compile`.
    InvalidPattern {
        index: usize,
        code: &'static str,
    },
}

#[derive(Clone, Debug)]
pub struct Options<'a> {
    pub context: usize,
    /// Linhas que casam QUALQUER padrao (busca em qualquer posicao da linha) saem das duas entradas.
    pub volatile_patterns: &'a [&'a str],
    pub budget: Duration,
}

impl Default for Options<'_> {
    fn default() -> Self {
        Self {
            context: DEFAULT_CONTEXT,
            volatile_patterns: &[],
            budget: DEFAULT_BUDGET,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Eol {
    /// Nenhuma quebra de linha no texto.
    None,
    Lf,
    Crlf,
    Mixed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct LineEndings {
    pub left: Eol,
    pub right: Eol,
}

/// `changed` conta linhas MODIFICADAS (o par removida+incluida de um bloco substituido);
/// `added`/`removed` contam so o excedente. Total incluido = added + changed; removido = removed + changed.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
pub struct Summary {
    pub added: usize,
    pub removed: usize,
    pub changed: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct Hidden {
    pub left: usize,
    pub right: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LineKind {
    Context,
    Removed,
    Added,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Line {
    pub kind: LineKind,
    /// Numero (a partir de 1) no texto esquerdo filtrado; ausente numa linha incluida.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_line: Option<usize>,
    /// Ja escapado para exibicao.
    pub text: String,
    /// A linha e a ultima do arquivo e nao termina em quebra.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub no_newline: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Hunk {
    pub old_start: usize,
    pub old_lines: usize,
    pub new_start: usize,
    pub new_lines: usize,
    pub lines: Vec<Line>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Diff {
    pub identical: bool,
    pub summary: Summary,
    pub hidden: Hidden,
    pub line_endings: LineEndings,
    pub display_escaped: bool,
    pub hunks: Vec<Hunk>,
}

impl Diff {
    /// Patch unificado das linhas mostradas (vazio quando identicas). Os rotulos saem escapados.
    pub fn unified_patch(&self, left_label: &str, right_label: &str) -> String {
        if self.hunks.is_empty() {
            return String::new();
        }
        let mut patch = format!(
            "--- {}\n+++ {}\n",
            printable(left_label, usize::MAX),
            printable(right_label, usize::MAX)
        );
        for hunk in &self.hunks {
            patch.push_str(&format!(
                "@@ -{},{} +{},{} @@\n",
                hunk.old_start, hunk.old_lines, hunk.new_start, hunk.new_lines
            ));
            for line in &hunk.lines {
                patch.push(match line.kind {
                    LineKind::Context => ' ',
                    LineKind::Removed => '-',
                    LineKind::Added => '+',
                });
                patch.push_str(&line.text);
                patch.push('\n');
                if line.no_newline {
                    patch.push_str("\\ No newline at end of file\n");
                }
            }
        }
        patch
    }
}

/// (texto da linha sem terminador, e a ultima linha e nao tem terminador). O segundo componente
/// faz `"a"` e `"a\n"` serem linhas diferentes.
type Token<'a> = (&'a str, bool);

fn split(text: &str) -> Result<(Vec<Token<'_>>, Eol), DiffError> {
    let mut lines = Vec::new();
    let (mut lf, mut crlf) = (false, false);
    let mut pieces = text.split('\n');
    // `split` sempre devolve ao menos um pedaco; o ultimo e o que vem depois da ultima quebra.
    let mut pending = pieces.next().unwrap_or("");
    for next in pieces {
        if lines.len() == MAX_LINES {
            return Err(DiffError::TooLarge(Overrun::Lines));
        }
        match pending.strip_suffix('\r') {
            Some(line) => {
                crlf = true;
                lines.push((line, false));
            }
            None => {
                lf = true;
                lines.push((pending, false));
            }
        }
        pending = next;
    }
    if !pending.is_empty() {
        if lines.len() == MAX_LINES {
            return Err(DiffError::TooLarge(Overrun::Lines));
        }
        lines.push((pending, true));
    }
    let eol = match (lf, crlf) {
        (true, true) => Eol::Mixed,
        (false, true) => Eol::Crlf,
        (true, false) => Eol::Lf,
        (false, false) => Eol::None,
    };
    Ok((lines, eol))
}

fn visible<'a>(
    lines: Vec<Token<'a>>,
    has_patterns: bool,
    is_volatile: &dyn Fn(&str) -> bool,
    deadline: Instant,
) -> Result<(Vec<Token<'a>>, usize), DiffError> {
    let total = lines.len();
    if !has_patterns {
        return Ok((lines, 0));
    }
    let mut kept = Vec::with_capacity(total);
    for token in lines {
        if Instant::now() > deadline {
            return Err(DiffError::TooLarge(Overrun::Time));
        }
        if !is_volatile(token.0) {
            kept.push(token);
        }
    }
    let hidden = total - kept.len();
    Ok((kept, hidden))
}

fn summarize(ops: &[DiffOp]) -> Summary {
    let mut summary = Summary::default();
    for op in ops {
        let (tag, old, new) = op.as_tag_tuple();
        let (removed, added) = (old.len(), new.len());
        match tag {
            DiffTag::Equal => {}
            DiffTag::Delete => summary.removed += removed,
            DiffTag::Insert => summary.added += added,
            DiffTag::Replace => {
                let paired = removed.min(added);
                summary.changed += paired;
                summary.removed += removed - paired;
                summary.added += added - paired;
            }
        }
    }
    summary
}

fn shown(text: &str, escaped: &mut bool) -> String {
    let visible = printable(text, usize::MAX);
    if visible != text {
        *escaped = true;
    }
    visible
}

fn hunk(group: &[DiffOp], old: &[Token<'_>], new: &[Token<'_>], escaped: &mut bool) -> Hunk {
    let mut lines = Vec::new();
    let (mut old_lines, mut new_lines) = (0, 0);
    let (old_origin, new_origin) = group
        .first()
        .map_or((0, 0), |op| (op.old_range().start, op.new_range().start));
    for op in group {
        let (tag, old_range, new_range) = op.as_tag_tuple();
        old_lines += old_range.len();
        new_lines += new_range.len();
        if tag == DiffTag::Equal {
            for (offset, index) in old_range.enumerate() {
                let (text, no_newline) = old[index];
                lines.push(Line {
                    kind: LineKind::Context,
                    old_line: Some(index + 1),
                    new_line: Some(new_range.start + offset + 1),
                    text: shown(text, escaped),
                    no_newline,
                });
            }
            continue;
        }
        for index in old_range {
            let (text, no_newline) = old[index];
            lines.push(Line {
                kind: LineKind::Removed,
                old_line: Some(index + 1),
                new_line: None,
                text: shown(text, escaped),
                no_newline,
            });
        }
        for index in new_range {
            let (text, no_newline) = new[index];
            lines.push(Line {
                kind: LineKind::Added,
                old_line: None,
                new_line: Some(index + 1),
                text: shown(text, escaped),
                no_newline,
            });
        }
    }
    // Convencao do patch unificado: um lado sem linhas aponta para a linha ANTERIOR.
    Hunk {
        old_start: if old_lines == 0 {
            old_origin
        } else {
            old_origin + 1
        },
        old_lines,
        new_start: if new_lines == 0 {
            new_origin
        } else {
            new_origin + 1
        },
        new_lines,
        lines,
    }
}

/// Compara dois textos ja em UTF-8 (a representacao, normalizada ou sanitizada, e escolha de quem
/// chama; o motor nao sabe de segredos). Falha fechada: qualquer estouro e erro.
pub fn compare(left: &str, right: &str, options: &Options<'_>) -> Result<Diff, DiffError> {
    if options.context > MAX_CONTEXT {
        return Err(DiffError::ContextOutOfRange);
    }
    if options.volatile_patterns.len() > MAX_PATTERNS {
        return Err(DiffError::TooManyPatterns);
    }
    let compiled = options
        .volatile_patterns
        .iter()
        .enumerate()
        .map(|(index, source)| {
            pattern::compile(source).map_err(|code| DiffError::InvalidPattern { index, code })
        })
        .collect::<Result<Vec<_>, _>>()?;
    if left.len() > MAX_SIDE_BYTES || right.len() > MAX_SIDE_BYTES {
        return Err(DiffError::TooLarge(Overrun::Bytes));
    }
    let Some(deadline) = Instant::now().checked_add(options.budget) else {
        return Err(DiffError::TooLarge(Overrun::Time));
    };
    let (left_lines, left_eol) = split(left)?;
    let (right_lines, right_eol) = split(right)?;
    let has_patterns = !compiled.is_empty();
    let is_volatile = |line: &str| compiled.iter().any(|regex| regex.is_match(line));
    let (old, hidden_left) = visible(left_lines, has_patterns, &is_volatile, deadline)?;
    let (new, hidden_right) = visible(right_lines, has_patterns, &is_volatile, deadline)?;

    let ops = capture_diff_slices_deadline(Algorithm::Myers, &old, &new, Some(deadline));
    // O prazo vencido faz o algoritmo devolver um diff valido mas nao minimo: recusa-se.
    if Instant::now() > deadline {
        return Err(DiffError::TooLarge(Overrun::Time));
    }
    let summary = summarize(&ops);
    let identical = summary == Summary::default();
    let mut display_escaped = false;
    let hunks = if identical {
        Vec::new()
    } else {
        group_diff_ops(ops, options.context)
            .iter()
            .map(|group| hunk(group, &old, &new, &mut display_escaped))
            .collect()
    };
    Ok(Diff {
        identical,
        summary,
        hidden: Hidden {
            left: hidden_left,
            right: hidden_right,
        },
        line_endings: LineEndings {
            left: left_eol,
            right: right_eol,
        },
        display_escaped,
        hunks,
    })
}
