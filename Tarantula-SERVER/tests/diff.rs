//! 03-T15: o motor de diff, sem banco. Cada protecao (limites, prazo, filtro de volateis, escape da
//! saida, quebra final) tem um teste que falha quando a regra e quebrada; as propriedades usam uma
//! semente fixa e um gerador proprio, entao a falha e reproduzivel.

use std::time::Duration;

use tarantula_server::diff::{
    DiffError, Eol, LineKind, MAX_CONTEXT, MAX_LINES, MAX_PATTERNS, MAX_SIDE_BYTES, Options,
    Overrun, compare,
};

fn context(context: usize) -> Options<'static> {
    Options {
        context,
        ..Options::default()
    }
}

/// Linhas (texto, terminada) como o motor as enxerga, com CRLF tratado como LF.
fn lines_of(text: &str) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        match rest.split_once('\n') {
            Some((line, tail)) => {
                out.push((line.strip_suffix('\r').unwrap_or(line).to_owned(), true));
                rest = tail;
            }
            None => {
                out.push((rest.to_owned(), false));
                break;
            }
        }
    }
    out
}

fn join(lines: &[(String, bool)]) -> String {
    lines
        .iter()
        .map(|(text, terminated)| format!("{text}{}", if *terminated { "\n" } else { "" }))
        .collect()
}

fn lf(text: &str) -> String {
    join(&lines_of(text))
}

/// Implementacao minima e independente de `patch`: confere contexto e linhas removidas contra o
/// original (inclusive a falta de quebra final) e devolve o texto resultante.
fn apply(patch: &str, original: &str) -> Result<String, String> {
    let source = lines_of(original);
    if patch.is_empty() {
        return Ok(join(&source));
    }
    let mut out: Vec<(String, bool)> = Vec::new();
    let mut cursor = 0;
    let mut rows = patch.lines().peekable();
    assert!(rows.next().is_some_and(|row| row.starts_with("--- ")));
    assert!(rows.next().is_some_and(|row| row.starts_with("+++ ")));
    while let Some(header) = rows.next() {
        let spec = header
            .strip_prefix("@@ -")
            .and_then(|rest| rest.strip_suffix(" @@"))
            .ok_or_else(|| format!("hunk header: {header}"))?;
        let (old, new) = spec.split_once(" +").ok_or("hunk header split")?;
        let (start, length) = old.split_once(',').ok_or("old range")?;
        let (start, length): (usize, usize) = (start.parse().unwrap(), length.parse().unwrap());
        let (_, new_length) = new.split_once(',').ok_or("new range")?;
        let new_length: usize = new_length.parse().unwrap();
        let first = if length == 0 { start } else { start - 1 };
        if first < cursor || first > source.len() {
            return Err(format!("hunk out of order or range: {header}"));
        }
        out.extend_from_slice(&source[cursor..first]);
        cursor = first;
        let mut entries: Vec<(char, String, bool)> = Vec::new();
        while let Some(row) = rows.peek() {
            if row.starts_with("@@ ") {
                break;
            }
            let row = rows.next().unwrap();
            if row == "\\ No newline at end of file" {
                entries.last_mut().ok_or("marker without line")?.2 = false;
                continue;
            }
            let mut chars = row.chars();
            let sign = chars.next().ok_or("empty patch row")?;
            assert!(matches!(sign, ' ' | '-' | '+'), "row: {row:?}");
            entries.push((sign, chars.as_str().to_owned(), true));
        }
        let (mut old_seen, mut new_seen) = (0, 0);
        for (sign, text, terminated) in entries {
            if sign != '+' {
                old_seen += 1;
                let Some(expected) = source.get(cursor) else {
                    return Err("patch reads past the end".to_owned());
                };
                if *expected != (text.clone(), terminated) {
                    return Err(format!("mismatch at line {}: {expected:?}", cursor + 1));
                }
                cursor += 1;
            }
            if sign != '-' {
                new_seen += 1;
                out.push((text, terminated));
            }
        }
        if (old_seen, new_seen) != (length, new_length) {
            return Err(format!("header counts disagree with the rows: {header}"));
        }
    }
    out.extend_from_slice(&source[cursor..]);
    Ok(join(&out))
}

/// Gerador xorshift com semente fixa.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

fn random_text(rng: &mut Rng) -> String {
    const WORDS: [&str; 7] = [
        "interface Gi0/1",
        " ip address 10.0.0.1",
        "!",
        "hostname r1",
        "ntp server 1.1.1.1",
        "café ünï",
        "",
    ];
    let count = rng.below(14);
    let mut text = String::new();
    for index in 0..count {
        text.push_str(WORDS[rng.below(WORDS.len())]);
        if index + 1 < count || rng.below(3) != 0 {
            text.push('\n');
        }
    }
    text
}

fn patch(left: &str, right: &str, context: usize) -> String {
    compare(left, right, &self::context(context))
        .unwrap()
        .unified_patch("left", "right")
}

#[test]
fn identical_texts_give_an_empty_diff_and_an_empty_patch() {
    for text in ["", "a", "a\n", "a\nb\nc\n", "\n\n", "x\ry\n"] {
        let result = compare(text, text, &context(3)).unwrap();
        assert!(result.identical, "{text:?}");
        assert!(result.hunks.is_empty());
        assert_eq!(
            (
                result.summary.added,
                result.summary.removed,
                result.summary.changed
            ),
            (0, 0, 0)
        );
        assert_eq!(result.unified_patch("l", "r"), "");
        assert!(!result.display_escaped);
    }
}

#[test]
fn empty_against_text_is_all_added_and_the_reverse_all_removed() {
    let added = compare("", "a\nb\n", &context(3)).unwrap();
    assert_eq!((added.summary.added, added.summary.removed), (2, 0));
    let hunk = &added.hunks[0];
    assert_eq!(
        (
            hunk.old_start,
            hunk.old_lines,
            hunk.new_start,
            hunk.new_lines
        ),
        (0, 0, 1, 2)
    );
    assert!(hunk.lines.iter().all(|line| line.kind == LineKind::Added));
    assert_eq!(apply(&added.unified_patch("l", "r"), "").unwrap(), "a\nb\n");

    let removed = compare("a\nb\n", "", &context(3)).unwrap();
    assert_eq!((removed.summary.added, removed.summary.removed), (0, 2));
    assert_eq!(
        apply(&removed.unified_patch("l", "r"), "a\nb\n").unwrap(),
        ""
    );
}

#[test]
fn counters_separate_added_removed_and_changed_lines() {
    let left = "a\nb\nc\nd\ne\n";
    // b,c -> X,Y,Z (2 changed + 1 added), e removed.
    let right = "a\nX\nY\nZ\nd\n";
    let result = compare(left, right, &context(3)).unwrap();
    assert_eq!(
        (
            result.summary.added,
            result.summary.removed,
            result.summary.changed
        ),
        (1, 1, 2)
    );
    assert_eq!(apply(&patch(left, right, 3), left).unwrap(), right);
}

#[test]
fn context_controls_the_lines_around_a_change_and_splits_far_apart_changes() {
    let left: String = (1..=30).map(|n| format!("line {n}\n")).collect();
    let right = left.replace("line 15\n", "line fifteen\n");
    for (size, shown) in [(0, 2), (1, 4), (3, 8), (50, 30 + 1)] {
        let result = compare(&left, &right, &context(size)).unwrap();
        assert_eq!(result.hunks.len(), 1, "context {size}");
        assert_eq!(result.hunks[0].lines.len(), shown.min(31), "context {size}");
        assert_eq!(apply(&patch(&left, &right, size), &left).unwrap(), right);
    }
    let three = compare(&left, &right, &context(3)).unwrap();
    let hunk = &three.hunks[0];
    assert_eq!((hunk.old_start, hunk.old_lines), (12, 7));
    assert_eq!(hunk.lines[0].old_line, Some(12));
    assert_eq!(hunk.lines[3].kind, LineKind::Removed);
    assert_eq!(hunk.lines[3].text, "line 15");

    // Two changes 20 lines apart: two hunks with context 3, one with context 12.
    let far = left
        .replace("line 5\n", "five\n")
        .replace("line 25\n", "twenty-five\n");
    assert_eq!(compare(&left, &far, &context(3)).unwrap().hunks.len(), 2);
    assert_eq!(compare(&left, &far, &context(12)).unwrap().hunks.len(), 1);
    for size in [0, 3, 12] {
        assert_eq!(apply(&patch(&left, &far, size), &left).unwrap(), far);
    }

    assert_eq!(
        compare("a", "b", &context(MAX_CONTEXT + 1)).unwrap_err(),
        DiffError::ContextOutOfRange
    );
    assert!(compare("a", "b", &context(MAX_CONTEXT)).is_ok());
}

#[test]
fn crlf_and_lf_are_the_same_line_but_the_difference_is_reported() {
    let result = compare("a\r\nb\r\n", "a\nb\n", &context(3)).unwrap();
    assert!(result.identical);
    assert_eq!(result.line_endings.left, Eol::Crlf);
    assert_eq!(result.line_endings.right, Eol::Lf);
    let mixed = compare("a\r\nb\n", "a\r\nb\r\n", &context(3)).unwrap();
    assert!(mixed.identical);
    assert_eq!(
        (mixed.line_endings.left, mixed.line_endings.right),
        (Eol::Mixed, Eol::Crlf)
    );
    assert_eq!(
        compare("a", "a", &context(3)).unwrap().line_endings.left,
        Eol::None
    );
    // A change is still a change, and the patch is in LF.
    let changed = "a\r\nb\r\n";
    let other = "a\r\nB\r\n";
    assert_eq!(
        apply(&patch(changed, other, 3), changed).unwrap(),
        lf(other)
    );
    // A lone CR is content, not a line end.
    let lone = compare("a\rb\n", "a\nb\n", &context(3)).unwrap();
    assert!(!lone.identical);
}

#[test]
fn a_missing_final_newline_is_a_difference_and_the_patch_says_so() {
    let result = compare("a\nb", "a\nb\n", &context(3)).unwrap();
    assert!(!result.identical);
    assert_eq!((result.summary.changed, result.summary.added), (1, 0));
    let text = result.unified_patch("l", "r");
    assert_eq!(text.matches("\\ No newline at end of file").count(), 1);
    assert_eq!(apply(&text, "a\nb").unwrap(), "a\nb\n");
    let back = patch("a\nb\n", "a\nb", 3);
    assert_eq!(apply(&back, "a\nb\n").unwrap(), "a\nb");
    // Both without the final newline: nothing to report.
    assert!(compare("a\nb", "a\nb", &context(3)).unwrap().identical);
    // The marker also follows a CONTEXT line that lacks the newline in both files.
    let tail = patch("x\ny\nz", "X\ny\nz", 3);
    assert!(tail.contains(" z\n\\ No newline at end of file\n"));
    assert_eq!(apply(&tail, "x\ny\nz").unwrap(), "X\ny\nz");
}

#[test]
fn unicode_lines_are_compared_exactly() {
    let left = "caf\u{e9}\n\u{65e5}\u{672c}\u{8a9e}\n\u{1f642} ok\n";
    let right = "caf\u{e9}\n\u{65e5}\u{672c}\n\u{1f642} ok\n";
    let result = compare(left, right, &context(3)).unwrap();
    assert_eq!(result.summary.changed, 1);
    assert_eq!(result.hunks[0].lines[1].text, "\u{65e5}\u{672c}\u{8a9e}");
    assert_eq!(apply(&patch(left, right, 3), left).unwrap(), right);
    // NFC and NFD spellings are different bytes and are reported as different lines.
    assert!(
        !compare("caf\u{e9}\n", "cafe\u{301}\n", &context(3))
            .unwrap()
            .identical
    );
}

#[test]
fn volatile_lines_leave_both_sides_and_are_counted() {
    let left = "! Last configuration change at 10:00:01 UTC\nhostname r1\n! NVRAM config last updated at 09:00\nntp 1.1.1.1\n";
    let right = "! Last configuration change at 22:41:59 UTC\nhostname r1\n! NVRAM config last updated at 21:00\nntp 2.2.2.2\n! extra comment\n";
    let plain = compare(left, right, &context(3)).unwrap();
    assert_eq!(plain.hidden.left + plain.hidden.right, 0);
    assert_eq!(plain.summary.changed + plain.summary.added, 4);

    let patterns = ["^! Last configuration change", "^! NVRAM config"];
    let hidden = compare(
        left,
        right,
        &Options {
            volatile_patterns: &patterns,
            ..Options::default()
        },
    )
    .unwrap();
    assert_eq!((hidden.hidden.left, hidden.hidden.right), (2, 2));
    assert_eq!((hidden.summary.changed, hidden.summary.added), (1, 1));
    let shown: Vec<_> = hidden
        .hunks
        .iter()
        .flat_map(|hunk| hunk.lines.iter().map(|line| line.text.as_str()))
        .collect();
    assert!(
        shown
            .iter()
            .all(|text| !text.starts_with("! Last") && !text.starts_with("! NVRAM"))
    );
    // Numbers, counters and the patch all refer to the filtered texts.
    assert_eq!(hidden.hunks[0].lines[0].old_line, Some(1));
    let filtered_left = "hostname r1\nntp 1.1.1.1\n";
    let filtered_right = "hostname r1\nntp 2.2.2.2\n! extra comment\n";
    let patch_text = hidden.unified_patch("l", "r");
    assert_eq!(apply(&patch_text, filtered_left).unwrap(), filtered_right);

    // Only volatile lines differ: identical after hiding.
    let only = compare(
        "! Last configuration change at 1\nx\n",
        "! Last configuration change at 2\nx\n",
        &Options {
            volatile_patterns: &["Last configuration"],
            ..Options::default()
        },
    )
    .unwrap();
    assert!(only.identical);
    assert_eq!(only.hidden.left, 1);
}

#[test]
fn volatile_patterns_are_validated_like_model_patterns() {
    let bad = |patterns: &[&str]| {
        compare(
            "a\n",
            "b\n",
            &Options {
                volatile_patterns: patterns,
                ..Options::default()
            },
        )
        .unwrap_err()
    };
    assert_eq!(
        bad(&["ok", "(unclosed"]),
        DiffError::InvalidPattern {
            index: 1,
            code: "pattern_invalid"
        }
    );
    assert_eq!(
        bad(&["a*"]),
        DiffError::InvalidPattern {
            index: 0,
            code: "pattern_matches_empty"
        }
    );
    assert_eq!(
        bad(&[""]),
        DiffError::InvalidPattern {
            index: 0,
            code: "pattern_empty"
        }
    );
    // Lookaround is not supported (linear-time engine): refused, not silently ignored.
    assert!(matches!(bad(&["(?=a)b"]), DiffError::InvalidPattern { .. }));
    let many = vec!["x"; MAX_PATTERNS + 1];
    assert_eq!(bad(&many), DiffError::TooManyPatterns);
    // A catastrophic-looking pattern is harmless on a long line (linear time).
    let long = "a".repeat(100_000);
    let result = compare(
        &format!("{long}\n"),
        "b\n",
        &Options {
            volatile_patterns: &["(a+)+$"],
            ..Options::default()
        },
    )
    .unwrap();
    assert_eq!(result.hidden.left, 1);
}

#[test]
fn the_size_limits_are_exact_and_an_overrun_is_an_error_never_a_partial_diff() {
    let at_limit = "a".repeat(MAX_SIDE_BYTES);
    assert!(compare(&at_limit, "b", &context(3)).is_ok());
    let over = "a".repeat(MAX_SIDE_BYTES + 1);
    assert_eq!(
        compare(&over, "b", &context(3)).unwrap_err(),
        DiffError::TooLarge(Overrun::Bytes)
    );
    assert_eq!(
        compare("b", &over, &context(3)).unwrap_err(),
        DiffError::TooLarge(Overrun::Bytes)
    );

    let lines = "\n".repeat(MAX_LINES);
    assert!(compare(&lines, &lines, &context(3)).is_ok());
    let too_many = "\n".repeat(MAX_LINES + 1);
    assert_eq!(
        compare(&too_many, "x\n", &context(3)).unwrap_err(),
        DiffError::TooLarge(Overrun::Lines)
    );
    assert_eq!(
        compare("x\n", &too_many, &context(3)).unwrap_err(),
        DiffError::TooLarge(Overrun::Lines)
    );
    // The last line without terminator counts as a line too.
    let unterminated = format!("{}x", "\n".repeat(MAX_LINES));
    assert_eq!(
        compare(&unterminated, "", &context(3)).unwrap_err(),
        DiffError::TooLarge(Overrun::Lines)
    );
}

#[test]
fn a_large_file_with_few_changes_is_compared_within_the_default_budget() {
    let left: String = (0..MAX_LINES).map(|n| format!("line {n}\n")).collect();
    let right = left
        .replace("line 10\n", "ten\n")
        .replace("line 49000\n", "changed\n");
    let result = compare(&left, &right, &context(3)).unwrap();
    assert_eq!(result.summary.changed, 2);
    assert_eq!(result.hunks.len(), 2);
}

#[test]
fn exceeding_the_time_budget_is_an_error_not_a_degraded_diff() {
    // Nothing in common: the algorithm has to work for the whole budget.
    let left: String = (0..20_000).map(|n| format!("left {n}\n")).collect();
    let right: String = (0..20_000).map(|n| format!("right {n}\n")).collect();
    let tiny = Options {
        budget: Duration::from_nanos(1),
        ..Options::default()
    };
    assert_eq!(
        compare(&left, &right, &tiny).unwrap_err(),
        DiffError::TooLarge(Overrun::Time)
    );
    // With volatile patterns the filtering loop honours the same budget.
    let with_patterns = Options {
        budget: Duration::from_nanos(1),
        volatile_patterns: &["zzz"],
        ..Options::default()
    };
    assert_eq!(
        compare(&left, &right, &with_patterns).unwrap_err(),
        DiffError::TooLarge(Overrun::Time)
    );
}

#[test]
fn hostile_text_is_escaped_in_every_output() {
    let hostile = "ok\n\u{1b}[31mred\u{1b}[0m\nbidi \u{202e}txt\nnul\u{0}byte\nline\u{2028}sep\nc1 \u{85} \u{9b}\nzw\u{200b}\u{feff}\ntag \u{e0041}\ncr\rinside\n+++ forged header\n@@ -1,1 +1,1 @@\n";
    let result = compare("", hostile, &context(3)).unwrap();
    assert!(result.display_escaped);
    let patch_text = result.unified_patch("evil\nlabel\u{1b}[0m", "r\u{202e}");
    let dangerous = |c: char| {
        (c.is_control() && c != '\n')
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{feff}' | '\u{2028}' | '\u{2029}' | '\u{e0000}'..='\u{e007f}')
    };
    assert!(!patch_text.chars().any(dangerous), "{patch_text:?}");
    for line in result.hunks.iter().flat_map(|hunk| &hunk.lines) {
        assert!(!line.text.chars().any(|c| c.is_control() || dangerous(c)));
    }
    assert!(patch_text.contains("\\u{1b}[31mred"));
    assert!(patch_text.starts_with("--- evil\\u{a}label\\u{1b}[0m\n+++ r\\u{202e}\n"));
    // Content that looks like a header stays a content line (prefixed by its sign).
    assert!(patch_text.contains("\n++++ forged header\n"));
    assert!(patch_text.contains("\n+@@ -1,1 +1,1 @@\n"));
    // Plain text is not marked as escaped.
    assert!(!compare("", "plain\n", &context(3)).unwrap().display_escaped);
}

#[test]
fn the_result_is_deterministic() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    for _ in 0..50 {
        let (left, right) = (random_text(&mut rng), random_text(&mut rng));
        assert_eq!(
            compare(&left, &right, &context(2)).unwrap(),
            compare(&left, &right, &context(2)).unwrap()
        );
    }
}

#[test]
fn property_applying_the_patch_rebuilds_the_right_side() {
    let mut rng = Rng(0x2545_F491_4F6C_DD1D);
    for round in 0..600 {
        let (left, right) = (random_text(&mut rng), random_text(&mut rng));
        let size = rng.below(5);
        let result = compare(&left, &right, &context(size)).unwrap();
        let text = result.unified_patch("l", "r");
        assert_eq!(
            apply(&text, &left).as_deref(),
            Ok(right.as_str()),
            "round {round}, context {size}\nleft={left:?}\nright={right:?}\n{text}"
        );
        // diff(a, a) is empty.
        assert!(compare(&left, &left, &context(size)).unwrap().identical);
        // Line count bookkeeping.
        let (old, new) = (lines_of(&left).len(), lines_of(&right).len());
        let summary = result.summary;
        assert_eq!(new, old - summary.removed + summary.added, "round {round}");
        // Swapping the sides swaps the totals (the pairing of a replaced block may differ).
        let back = compare(&right, &left, &context(size)).unwrap().summary;
        assert_eq!(
            (back.added + back.changed, back.removed + back.changed),
            (
                summary.removed + summary.changed,
                summary.added + summary.changed
            ),
            "round {round}"
        );
    }
}

#[test]
fn the_patch_does_not_apply_to_a_different_original() {
    // The applier used above is not a rubber stamp: it rejects a patch for another text.
    let text = patch("a\nb\nc\n", "a\nX\nc\n", 3);
    assert!(apply(&text, "a\nb\nc\n").is_ok());
    assert!(apply(&text, "a\nq\nc\n").is_err());
    assert!(apply(&text, "a\nb\nc").is_err());
}
