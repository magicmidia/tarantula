//! Leitura incremental de uma sessao de texto e deteccao de prompt/marca de pagina.
//!
//! Regras (a saida do equipamento e hostil):
//! * so a LINHA EM ANDAMENTO (depois do ultimo `\n`) pode ser prompt: texto parecido com o prompt
//!   no meio de uma linha, ou numa linha ja terminada, nunca encerra o passo;
//! * o padrao do modelo precisa casar a linha em andamento INTEIRA (`\A(?:fonte)\z`), renderizada
//!   como um terminal a mostraria (sem ANSI; `\r`/`\b` aplicados). Uma linha mais longa que
//!   `TAIL_WINDOW` bytes nunca e prompt;
//! * um casamento e apenas provisorio: o motor espera `settle` (relogio do proprio motor) sem novos
//!   bytes antes de aceitar.

use regex::{Regex, RegexBuilder};
use tarantula_device_model::limits;

use super::{CollectError, normalize};

/// Bytes da linha em andamento examinados a cada leitura (um prompt tem dezenas de bytes).
pub(crate) const TAIL_WINDOW: usize = 1024;

/// Substituto de um segredo apagado: tamanho FIXO (o comprimento da senha nao vaza).
pub(crate) const SCRUB_MARK: &[u8] = b"********";
/// Segredos menores nao sao apagados por valor (apagariam trechos comuns do texto).
pub(crate) const MIN_SCRUB_CHARS: usize = 6;

/// Padrao do modelo exigido sobre a linha em andamento inteira, com os tetos do contrato.
pub(crate) fn anchored_line(source: &str) -> Result<Regex, CollectError> {
    RegexBuilder::new(&format!("\\A(?:{source})\\z"))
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

    fn line_begin(&self) -> usize {
        self.line_start.max(self.scan_from)
    }

    fn tail_start(&self) -> usize {
        self.line_begin()
            .max(self.buf.len().saturating_sub(TAIL_WINDOW))
    }

    /// A linha em andamento nao cabe na janela: so o fim dela seria examinado.
    pub(crate) fn tail_truncated(&self) -> bool {
        self.tail_start() > self.line_begin()
    }

    /// Linha em andamento como o terminal a mostraria.
    pub(crate) fn tail_text(&self) -> String {
        normalize::render_tail(&self.buf[self.tail_start()..])
    }

    /// Registra que uma tecla de pagina foi enviada para a marca que ocupa a linha em andamento
    /// inteira: o trecho sai da representacao normalizada e a area examinada recomeca depois dele.
    pub(crate) fn page_sent(&mut self) {
        self.cuts.push((self.tail_start(), self.buf.len()));
        self.scan_from = self.buf.len();
    }
}

/// Troca cada ocorrencia de `needle` em `buf` por `SCRUB_MARK` (ocorrencias que se tocam ou se
/// sobrepoem viram uma so marca). Com `partial_suffix`, o sufixo de `buf` que seja prefixo de
/// `needle` tambem sai (uma saida interrompida pode ter cortado o segredo no meio). KMP: linear e
/// sem copiar o segredo para estruturas auxiliares. Devolve o novo texto e quantos trechos foram
/// trocados.
pub(crate) fn scrub(buf: Vec<u8>, needle: &[u8], partial_suffix: bool) -> (Vec<u8>, u32) {
    if needle.is_empty() {
        return (buf, 0);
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
    let mut spans: Vec<(usize, usize)> = Vec::new();
    let mut count = 0_u32;
    fn add(start: usize, end: usize, spans: &mut Vec<(usize, usize)>) {
        match spans.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => spans.push((start, end)),
        }
    }
    k = 0;
    for (i, &byte) in buf.iter().enumerate() {
        while k > 0 && needle[k] != byte {
            k = fail[k - 1];
        }
        if needle[k] == byte {
            k += 1;
        }
        if k == needle.len() {
            add(i + 1 - k, i + 1, &mut spans);
            count = count.saturating_add(1);
            k = fail[k - 1];
        }
    }
    if partial_suffix && k > 0 {
        add(buf.len() - k, buf.len(), &mut spans);
        count = count.saturating_add(1);
    }
    if spans.is_empty() {
        return (buf, 0);
    }
    let mut out = Vec::with_capacity(buf.len() + SCRUB_MARK.len());
    let mut from = 0;
    for (start, end) in spans {
        out.extend_from_slice(&buf[from..start]);
        out.extend_from_slice(SCRUB_MARK);
        from = end;
    }
    out.extend_from_slice(&buf[from..]);
    (out, count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_unfinished_line_can_be_a_prompt() {
        let prompt = anchored_line("[A-Za-z0-9_-]+# ?$").expect("regex");
        let mut reader = Reader::new(true);
        reader.push(b"line with SW1# inside\r\nSW1#\r\n");
        assert!(!prompt.is_match(&reader.tail_text()));
        reader.push(b"SW1# ");
        assert!(prompt.is_match(&reader.tail_text()));
        reader.push(b"more");
        assert!(!prompt.is_match(&reader.tail_text()));
    }

    #[test]
    fn the_pattern_must_cover_the_whole_unfinished_line() {
        let more = anchored_line("--More--").expect("regex");
        let prompt = anchored_line("[A-Za-z0-9_-]+# ?$").expect("regex");
        let mut reader = Reader::new(true);
        reader.push(b"--More-- and then text");
        assert!(!more.is_match(&reader.tail_text()), "texto depois da marca");
        let mut reader = Reader::new(true);
        reader.push(b"interface description SW1#");
        assert!(
            !prompt.is_match(&reader.tail_text()),
            "texto antes do prompt: nao e o prompt"
        );
        reader.push(b"\r\nSW1# ");
        assert!(prompt.is_match(&reader.tail_text()));
    }

    #[test]
    fn a_line_longer_than_the_window_is_never_a_prompt_candidate() {
        let mut reader = Reader::new(true);
        reader.push(&vec![b'a'; TAIL_WINDOW * 2]);
        reader.push(b"# ");
        assert!(reader.tail_truncated());
        let mut reader = Reader::new(true);
        reader.push(&vec![b'a'; TAIL_WINDOW - 10]);
        assert!(!reader.tail_truncated());
    }

    #[test]
    fn page_markers_are_cut_and_scanning_restarts() {
        let more = anchored_line("--More--").expect("regex");
        let mut reader = Reader::new(true);
        reader.push(b"a\r\n--More--");
        assert!(more.is_match(&reader.tail_text()));
        reader.page_sent();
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

    fn scrubbed(text: &[u8], needle: &[u8], partial: bool) -> (String, u32) {
        let (out, count) = scrub(text.to_vec(), needle, partial);
        (String::from_utf8(out).expect("utf8"), count)
    }

    #[test]
    fn scrub_uses_a_fixed_mark_and_merges_touching_matches() {
        assert_eq!(
            scrubbed(b"xxsecretsecretyy aaa", b"secret", false),
            ("xx********yy aaa".to_owned(), 2)
        );
        assert_eq!(
            scrubbed(b"a secret b", b"secret", false).0,
            "a ******** b",
            "o tamanho da marca nao depende do segredo"
        );
        assert_eq!(
            scrubbed(b"aaaaaaa", b"aaaa", false),
            ("********".to_owned(), 4)
        );
        assert_eq!(scrubbed(b"abc", b"", false), ("abc".to_owned(), 0));
        assert_eq!(
            scrubbed(b"nothing", b"secret", true),
            ("nothing".to_owned(), 0)
        );
    }

    #[test]
    fn a_cut_off_secret_at_the_end_is_scrubbed_only_when_asked() {
        assert_eq!(
            scrubbed(b"ok pw-S3c", b"pw-S3cr3t", true),
            ("ok ********".to_owned(), 1)
        );
        assert_eq!(scrubbed(b"ok pw-S3c", b"pw-S3cr3t", false).0, "ok pw-S3c");
        assert_eq!(scrubbed(b"ok p", b"pw-S3cr3t", true).0, "ok ********");
        // sufixo que NAO e prefixo do segredo
        assert_eq!(scrubbed(b"ok S3c", b"pw-S3cr3t", true).0, "ok S3c");
    }
}
