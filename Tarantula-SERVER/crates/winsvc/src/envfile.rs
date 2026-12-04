//! Arquivo de ambiente do SERVER como servico: o SCM nao tem `EnvironmentFile` do systemd, entao
//! `serve --service --env-file <f>` le `CHAVE=VALOR` (uma por linha; `#` comenta; sem aspas nem
//! expansao) e o corpo do servico as poe no ambiente do processo ANTES de subir o runtime. O
//! arquivo guarda segredos: `service install` aplica a ACL restrita nele e o arranque a confere.

pub fn parse(text: &str) -> Result<Vec<(String, String)>, String> {
    let mut pairs = Vec::new();
    for (number, line) in text.lines().enumerate() {
        let line = line.trim_end();
        if line.trim_start().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("line {}: expected KEY=VALUE", number + 1));
        };
        let key = key.trim();
        let valid = key.starts_with(|first: char| first.is_ascii_uppercase())
            && key
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_');
        if !valid || value.contains('\0') {
            return Err(format!("line {}: invalid name or value", number + 1));
        }
        pairs.push((key.to_owned(), value.to_owned()));
    }
    Ok(pairs)
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn pairs_comments_and_blank_lines() {
        let pairs = parse("# c\n\nTARANTULA_A=1\r\n  TARANTULA_B=x=y \n").unwrap();
        assert_eq!(
            pairs,
            vec![
                ("TARANTULA_A".into(), "1".into()),
                ("TARANTULA_B".into(), "x=y".into())
            ]
        );
    }

    #[test]
    fn malformed_lines_stop_the_start() {
        for bad in ["no equals", "lower=1", "1A=1", "=1", "A B=1"] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}
