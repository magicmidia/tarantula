//! Integridade das migrações centrais do SERVER (roadmap 01R-T1, regra T-01).
//!
//! `migrations/*.sql` é comparado com `tests/fixtures/migrations.sha256` (formato `sha256sum`).
//! O hash é SHA-256 do conteúdo com cada CRLF trocado por LF: o blob do Git é LF, e o checkout
//! Windows com `core.autocrlf=true` grava CRLF; sem a normalização o mesmo commit teria dois hashes.
//!
//! Regras (ver `verificar`):
//! - migração listada no manifesto que foi editada ou removida falha;
//! - o baseline 0001..=0036 precisa estar inteiro no manifesto;
//! - migração nova (número maior que o último listado) só passa se a linha for acrescentada ao manifesto;
//! - número já coberto e ausente do manifesto falha (inserção no meio da sequência ou linha apagada).
//!
//! Limite: o teste não lê o histórico do Git. Apagar a linha do manifesto junto com o arquivo só
//! aparece na revisão do diff. O sqlx calcula SHA-384 sobre os bytes brutos e não normaliza CRLF;
//! essa verificação continua sendo dele (`_sqlx_migrations` e `migrate!`).

use std::{fs, path::Path};

use ring::digest::{SHA256, digest};

/// Último número do baseline congelado (01R-T1). Migrações acima dele são novas.
const BASELINE_ULTIMA: u32 = 36;
const MANIFESTO: &str = "tests/fixtures/migrations.sha256";
const PASTA: &str = "migrations";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 do conteúdo com cada CRLF trocado por LF (um CR solto permanece).
fn sha256_normalizado(bruto: &[u8]) -> String {
    let mut normal = Vec::with_capacity(bruto.len());
    let mut i = 0;
    while i < bruto.len() {
        if bruto[i] == b'\r' && bruto.get(i + 1) == Some(&b'\n') {
            i += 1;
            continue;
        }
        normal.push(bruto[i]);
        i += 1;
    }
    hex(digest(&SHA256, &normal).as_ref())
}

/// `0007_nome.sql` devolve 7. Qualquer outra forma devolve `None`.
fn versao_de(nome: &str) -> Option<u32> {
    let (numero, resto) = nome.split_once('_')?;
    let valido =
        numero.len() == 4 && numero.bytes().all(|b| b.is_ascii_digit()) && resto.ends_with(".sql");
    if valido { numero.parse().ok() } else { None }
}

/// Regras puras, sem disco. Devolve uma mensagem por problema (vazio = íntegro).
fn verificar(manifesto: &str, arquivos: &[(String, Vec<u8>)], baseline: u32) -> Vec<String> {
    let mut erros = Vec::new();

    // Manifesto: `<sha256>  <arquivo>` em ordem crescente de número.
    let mut entradas: Vec<(u32, String, String)> = Vec::new();
    for (n, linha) in manifesto.lines().enumerate() {
        let linha = linha.trim_end_matches('\r');
        if linha.trim().is_empty() || linha.starts_with('#') {
            continue;
        }
        let Some((hash, arquivo)) = linha.split_once("  ") else {
            erros.push(format!(
                "manifesto linha {}: formato esperado `<sha256>  <arquivo>`",
                n + 1
            ));
            continue;
        };
        let hash_ok = hash.len() == 64
            && hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let versao = versao_de(arquivo);
        match versao {
            Some(v) if hash_ok => {
                if entradas.last().is_some_and(|(ultima, _, _)| *ultima >= v) {
                    erros.push(format!(
                        "manifesto linha {}: {arquivo} fora de ordem ou repetido",
                        n + 1
                    ));
                }
                entradas.push((v, arquivo.to_string(), hash.to_string()));
            }
            _ => erros.push(format!(
                "manifesto linha {}: hash ou nome inválido ({arquivo})",
                n + 1
            )),
        }
    }

    // O baseline inteiro precisa estar listado: linha não se apaga.
    for v in 1..=baseline {
        if !entradas.iter().any(|(e, _, _)| *e == v) {
            erros.push(format!(
                "baseline: falta no manifesto a linha da migração {v:04} (o baseline 0001..={baseline:04} não perde linhas)"
            ));
        }
    }

    // Arquivos em disco.
    let mut em_disco: Vec<(u32, String, String)> = Vec::new();
    for (nome, bruto) in arquivos {
        match versao_de(nome) {
            Some(v) => em_disco.push((v, nome.clone(), sha256_normalizado(bruto))),
            None => erros.push(format!(
                "migrations/{nome}: nome fora do padrão NNNN_descricao.sql"
            )),
        }
    }
    let mut numeros: Vec<u32> = em_disco.iter().map(|(v, _, _)| *v).collect();
    numeros.sort_unstable();
    for par in numeros.windows(2) {
        if par[0] == par[1] {
            erros.push(format!(
                "migrations: mais de um arquivo com o número {:04}",
                par[0]
            ));
        }
    }

    // Cada linha do manifesto: o arquivo existe e tem o mesmo hash.
    for (_, arquivo, esperado) in &entradas {
        match em_disco.iter().find(|(_, nome, _)| nome == arquivo) {
            None => erros.push(format!(
                "REMOVIDA: migrations/{arquivo} consta no manifesto e não existe mais. Migração não se remove: restaure o arquivo."
            )),
            Some((_, _, obtido)) if obtido != esperado => erros.push(format!(
                "EDITADA: migrations/{arquivo}: sha256 esperado {esperado}, obtido {obtido}. Migração já listada não se edita: restaure o conteúdo (git restore) e faça a mudança em migração nova (T-01)."
            )),
            Some(_) => {}
        }
    }

    // Arquivo sem linha: só é aceito se for posterior ao último listado.
    let ultima = entradas.iter().map(|(v, _, _)| *v).max().unwrap_or(0);
    for (v, nome, _) in &em_disco {
        if entradas.iter().any(|(_, a, _)| a == nome) {
            continue;
        }
        if *v <= ultima {
            erros.push(format!(
                "FORA DO MANIFESTO: migrations/{nome} (número {v:04}) não está listado e não é posterior à última congelada ({ultima:04}). Não se insere migração no meio da sequência."
            ));
        } else {
            erros.push(format!(
                "NOVA NÃO REGISTRADA: migrations/{nome}. Migração nova só é aceita com a linha `<sha256>  {nome}` acrescentada ao fim de tests/fixtures/migrations.sha256 no mesmo commit."
            ));
        }
    }
    erros
}

#[test]
fn migracoes_congeladas_batem_com_o_manifesto() {
    let raiz = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifesto = fs::read_to_string(raiz.join(MANIFESTO))
        .unwrap_or_else(|e| panic!("manifesto {MANIFESTO} ilegível: {e}"));
    let mut arquivos = Vec::new();
    for entrada in fs::read_dir(raiz.join(PASTA)).expect("pasta migrations") {
        let entrada = entrada.expect("entrada de migrations");
        let nome = entrada.file_name().to_string_lossy().into_owned();
        if !nome.ends_with(".sql") {
            continue;
        }
        let bruto = fs::read(entrada.path()).unwrap_or_else(|e| panic!("ler {nome}: {e}"));
        arquivos.push((nome, bruto));
    }
    let erros = verificar(&manifesto, &arquivos, BASELINE_ULTIMA);
    assert!(
        erros.is_empty(),
        "{} problema(s) em migrations/ (manifesto {MANIFESTO}):\n{}",
        erros.len(),
        erros.join("\n")
    );
}

#[test]
fn normalizacao_troca_crlf_e_preserva_cr_solto() {
    assert_eq!(
        sha256_normalizado(b"a\r\nb\r\n"),
        sha256_normalizado(b"a\nb\n")
    );
    assert_ne!(sha256_normalizado(b"a\rb"), sha256_normalizado(b"a\nb"));
}

#[cfg(test)]
mod regras {
    use super::*;

    fn arq(nome: &str, conteudo: &str) -> (String, Vec<u8>) {
        (nome.to_string(), conteudo.as_bytes().to_vec())
    }

    fn linha(arquivos: &[(String, Vec<u8>)], nome: &str) -> String {
        let (_, bruto) = arquivos
            .iter()
            .find(|(n, _)| n == nome)
            .expect("arquivo da fixture");
        format!("{}  {nome}\n", sha256_normalizado(bruto))
    }

    fn base() -> Vec<(String, Vec<u8>)> {
        vec![
            arq("0001_a.sql", "create table a ();\n"),
            arq("0002_b.sql", "create table b ();\n"),
        ]
    }

    #[test]
    fn manifesto_fiel_passa() {
        let arquivos = base();
        let m = format!(
            "{}{}",
            linha(&arquivos, "0001_a.sql"),
            linha(&arquivos, "0002_b.sql")
        );
        assert!(verificar(&m, &arquivos, 2).is_empty());
    }

    #[test]
    fn edicao_de_migracao_listada_falha() {
        let original = base();
        let m = format!(
            "{}{}",
            linha(&original, "0001_a.sql"),
            linha(&original, "0002_b.sql")
        );
        let mut editado = base();
        editado[1].1.push(b' ');
        let erros = verificar(&m, &editado, 2);
        assert!(
            erros
                .iter()
                .any(|e| e.starts_with("EDITADA: migrations/0002_b.sql")),
            "{erros:?}"
        );
    }

    #[test]
    fn remocao_de_migracao_listada_falha() {
        let original = base();
        let m = format!(
            "{}{}",
            linha(&original, "0001_a.sql"),
            linha(&original, "0002_b.sql")
        );
        let sem_segunda = vec![base().remove(0)];
        let erros = verificar(&m, &sem_segunda, 2);
        assert!(
            erros
                .iter()
                .any(|e| e.starts_with("REMOVIDA: migrations/0002_b.sql")),
            "{erros:?}"
        );
    }

    #[test]
    fn nova_migracao_so_passa_acrescentada_ao_manifesto() {
        let mut arquivos = base();
        arquivos.push(arq("0003_c.sql", "create table c ();\n"));
        let m = format!(
            "{}{}",
            linha(&arquivos, "0001_a.sql"),
            linha(&arquivos, "0002_b.sql")
        );
        let erros = verificar(&m, &arquivos, 2);
        assert!(
            erros
                .iter()
                .any(|e| e.starts_with("NOVA NÃO REGISTRADA: migrations/0003_c.sql")),
            "{erros:?}"
        );
        let acrescentado = format!("{m}{}", linha(&arquivos, "0003_c.sql"));
        assert!(verificar(&acrescentado, &arquivos, 2).is_empty());
    }

    #[test]
    fn insercao_no_meio_da_sequencia_falha() {
        let mut arquivos = base();
        arquivos.push(arq("0002_x.sql", "select 1;\n"));
        let m = format!(
            "{}{}",
            linha(&arquivos, "0001_a.sql"),
            linha(&arquivos, "0002_b.sql")
        );
        let erros = verificar(&m, &arquivos, 2);
        assert!(
            erros
                .iter()
                .any(|e| e.contains("mais de um arquivo com o número 0002")),
            "{erros:?}"
        );
        assert!(
            erros
                .iter()
                .any(|e| e.starts_with("FORA DO MANIFESTO: migrations/0002_x.sql")),
            "{erros:?}"
        );
    }

    #[test]
    fn baseline_sem_linha_falha() {
        let arquivos = base();
        let so_primeira = linha(&arquivos, "0001_a.sql");
        let erros = verificar(&so_primeira, &arquivos, 2);
        assert!(
            erros
                .iter()
                .any(|e| e.starts_with("baseline: falta no manifesto a linha da migração 0002")),
            "{erros:?}"
        );
    }
}
