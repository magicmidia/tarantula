//! Expressoes regulares do modelo. Todas passam por `compile`: o AGENT usa a mesma funcao, entao
//! o que o SERVER publicou compila igual la.
//!
//! O crate `regex` combina automatos finitos: o tempo de uma busca e linear no tamanho do texto,
//! nao existe retrocesso catastrofico (`(a+)+$` e inofensivo) e nao existem lookaround nem
//! backreference (a sintaxe e recusada). O que resta controlar e o TAMANHO: comprimento do fonte,
//! programa compilado, cache do DFA e aninhamento.

use regex::{Error, Regex, RegexBuilder};

use crate::limits;

/// Compila com os tetos do contrato. O codigo devolvido e estavel (aparece em `Issue`).
pub fn compile(source: &str) -> Result<Regex, &'static str> {
    if source.is_empty() {
        return Err("pattern_empty");
    }
    if source.len() > limits::MAX_PATTERN_BYTES {
        return Err("pattern_too_long");
    }
    if source.chars().any(char::is_control) {
        return Err("pattern_control_character");
    }
    let regex = RegexBuilder::new(source)
        .size_limit(limits::REGEX_SIZE_LIMIT)
        .dfa_size_limit(limits::REGEX_DFA_SIZE_LIMIT)
        .nest_limit(limits::REGEX_NEST_LIMIT)
        .build()
        .map_err(|error| match error {
            Error::CompiledTooBig(_) => "pattern_too_complex",
            _ => "pattern_invalid",
        })?;
    // Uma expressao que casa o texto vazio casaria em qualquer posicao: um `expect` imediato, uma
    // paginacao sem fim ou uma redacao que insere o texto novo entre todos os caracteres.
    if regex.is_match("") {
        return Err("pattern_matches_empty");
    }
    Ok(regex)
}

/// Confere o texto de substituicao de uma redacao contra a expressao compilada. So `${N}` com
/// `N >= 1` existente e `$$`; `${0}` devolveria o segredo inteiro.
pub fn check_replacement(replacement: &str, regex: &Regex) -> Result<(), &'static str> {
    if replacement.chars().count() > limits::MAX_REPLACEMENT_CHARS {
        return Err("replacement_too_long");
    }
    if replacement.chars().any(char::is_control) {
        return Err("replacement_control_character");
    }
    let mut chars = replacement.chars().peekable();
    while let Some(character) = chars.next() {
        if character != '$' {
            continue;
        }
        match chars.next() {
            Some('$') => {}
            Some('{') => {
                let mut digits = String::new();
                loop {
                    match chars.next() {
                        Some('}') => break,
                        Some(digit) if digit.is_ascii_digit() && digits.len() < 3 => {
                            digits.push(digit);
                        }
                        _ => return Err("replacement_invalid_reference"),
                    }
                }
                let group: usize = digits
                    .parse()
                    .map_err(|_| "replacement_invalid_reference")?;
                if group == 0 {
                    return Err("replacement_whole_match");
                }
                if group >= regex.captures_len() {
                    return Err("replacement_unknown_group");
                }
            }
            _ => return Err("replacement_invalid_reference"),
        }
    }
    Ok(())
}
