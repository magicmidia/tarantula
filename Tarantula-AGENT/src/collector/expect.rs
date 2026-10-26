//! Leitura incremental de uma sessao de texto e deteccao de prompt/marca de pagina.
//!
//! Regras (a saida do equipamento e hostil):
//! * so a LINHA EM ANDAMENTO (depois do ultimo `\n`) pode ser prompt: texto parecido com o prompt
//!   no meio de uma linha, ou numa linha ja terminada, nunca encerra o passo;
//! * o padrao do modelo e exigido ATE O FIM da linha em andamento (`(?:fonte)\z`), renderizada
//!   como um terminal a mostraria (sem ANSI; `\r`/`\b` aplicados) e limitada a `TAIL_WINDOW` bytes;
//! * um casamento e apenas provisorio: o motor espera `settle` sem novos bytes antes de aceitar
//!   (um prompt falso partido entre duas leituras e seguido de mais texto continua o passo).

use regex::{Regex, RegexBuilder};
use tarantula_device_model::limits;

use super::{CollectError, normalize};

/// Bytes da linha em andamento examinados a cada leitura (um prompt tem dezenas de bytes).
pub(crate) const TAIL_WINDOW: usize = 1024;

/// Padrao do modelo exigido no fim da linha em andamento, com os mesmos tetos do contrato.
pub(crate) fn anchored_end(source: &str) -> Result<Regex, CollectError> {
    RegexBuilder::new(&format!("(?:{source})\\z"))
        .size_limit(limits::REGEX_SIZE_LIMIT)
        .dfa_size_limit(limits::REGEX_DFA_SIZE_LIMIT)
        .nest_limit(limits::REGEX_NEST_LIMIT)
        .build()
        .map_err(|_| CollectError::PatternRejected)
}

/// Bytes de um passo de leitura e a posicao da linha em andamento.
pub(crate) struct Reader {
    pub(crate) buf: Vec<u8>,
    /// Descarta o que ficou para tras (so o fim importa): `expect`.
    discard_old: bool,
    /// Inicio da linha em andamento (depois do ultimo `\n`).
    line_start: usize,
    /// Inicio da area ainda nao examinada para marcas de pagina (apos a ultima tecla enviada).
    scan_from: usize,
    pub(crate) bytes: u64,
    pub(crate) lines: u64,
    /// Trechos do `buf` que sao marcas de pagina inteiras (removidos da representacao normalizada).
    pub(crate) cuts: Vec<(usize, usize)>,
}

impl Reader {
    pub(crate) fn new(keep_everything: bool) -> Self {
        Self {
            buf: Vec::new(),
            discard_old: !keep_everything,
            line_start: 0,
            scan_from: 0,
            bytes: 0,
            lines: 0,
            cuts: Vec::new(),
        }
    }

    pub(crate) fn push(&mut self, chunk: &[u8]) {
        self.bytes += chunk.len() as u64;
        self.lines += chunk.iter().filter(|b| **b == b'\n').count() as u64;
        let base = self.buf.len();
        self.buf.extend_from_slice(chunk);
        if let Some(last) = chunk.iter().rposition(|b| *b == b'\n') {
            self.line_start = base + last + 1;
        }
        if self.discard_old && self.buf.len() > 2 * TAIL_WINDOW {
            let cut = self.buf.len() - TAIL_WINDOW;
            self.buf.drain(..cut);
            self.line_start = self.line_start.saturating_sub(cut);
            self.scan_from = self.scan_from.saturating_sub(cut);
        }
    }

    fn tail_start(&self) -> usize {
        self.line_start
            .max(self.scan_from)
            .max(self.buf.len().saturating_sub(TAIL_WINDOW))
    }

    /// Linha em andamento como o terminal a mostraria.
    pub(crate) fn tail_text(&self) -> String {
        normalize::render_tail(&self.buf[self.tail_start()..])
    }

    /// Registra que uma tecla de pagina foi enviada: a area examinada recomeca depois dela. Se a
    /// linha em andamento e SO a marca, o trecho sai da representacao normalizada.
    pub(crate) fn page_sent(&mut self, marker: &Regex) {
        let start = self.tail_start();
        let tail = self.tail_text();
        let shown = tail.trim_start();
        if marker
            .find(shown)
            .is_some_and(|found| found.start() == 0 && found.end() == shown.len())
        {
            self.cuts.push((start, self.buf.len()));
        }
        self.scan_from = self.buf.len();
    }
}

/// Apaga (`*`, mesmo tamanho) cada ocorrencia de `needle` em `buf`; KMP: linear, sem copiar o
/// segredo para estruturas auxiliares.
pub(crate) fn scrub_in_place(buf: &mut [u8], needle: &[u8]) {
    if needle.is_empty() {
        return;
    }
    let mut fail = vec![0_usize; needle.len()];
    let mut k = 0;
    for i in 1..needle.len() {
        while k > 0 && needle[i] != needle[k] {
            k = fail[k - 1];
        }
        if needle[i] == needle[k] {
            k += 1;
        }
        fail[i] = k;
    }
    k = 0;
    for i in 0..buf.len() {
        let byte = buf[i];
        while k > 0 && needle[k] != byte {
            k = fail[k - 1];
        }
        if needle[k] == byte {
            k += 1;
        }
        if k == needle.len() {
            buf[i + 1 - k..=i].fill(b'*');
            k = fail[k - 1];
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_unfinished_line_can_be_a_prompt() {
        let prompt = anchored_end("[A-Za-z0-9_-]+# ?$").expect("regex");
        let mut reader = Reader::new(true);
        reader.push(b"line with SW1# inside\r\nSW1#\r\n");
        assert!(!prompt.is_match(&reader.tail_text()));
        reader.push(b"SW1# ");
        assert!(prompt.is_match(&reader.tail_text()));
        reader.push(b"more");
        assert!(!prompt.is_match(&reader.tail_text()));
    }

    #[test]
    fn the_pattern_must_reach_the_end_of_the_line() {
        let more = anchored_end("--More--").expect("regex");
        let mut reader = Reader::new(true);
        reader.push(b"--More-- and then text");
        assert!(!more.is_match(&reader.tail_text()));
    }

    #[test]
    fn page_markers_alone_on_their_line_are_cut_and_scanning_restarts() {
        let more = anchored_end("--More--").expect("regex");
        let mut reader = Reader::new(true);
        reader.push(b"a\r\n--More--");
        assert!(more.is_match(&reader.tail_text()));
        reader.page_sent(&more);
        assert_eq!(reader.cuts, vec![(3, 11)]);
        assert_eq!(reader.tail_text(), "");
        reader.push(b"\x08\x08b\r\n");
        assert_eq!(reader.tail_text(), "");
    }

    #[test]
    fn discarding_reader_keeps_a_bounded_window() {
        let mut reader = Reader::new(false);
        for _ in 0..100 {
            reader.push(&[b'x'; 500]);
        }
        assert!(reader.buf.len() <= 2 * TAIL_WINDOW);
        assert_eq!(reader.bytes, 50_000);
    }

    #[test]
    fn scrub_covers_overlaps_chunks_and_nothing_else() {
        let mut buf = b"xxsecretsecretyy aaa".to_vec();
        scrub_in_place(&mut buf, b"secret");
        assert_eq!(buf, b"xx************yy aaa");
        let mut buf = b"aaaa".to_vec();
        scrub_in_place(&mut buf, b"aa");
        assert_eq!(buf, b"****");
        let mut buf = b"abc".to_vec();
        scrub_in_place(&mut buf, b"");
        assert_eq!(buf, b"abc");
    }
}
