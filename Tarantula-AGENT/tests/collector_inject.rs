//! Interpolacao de comandos: parametros so entram por `Param::accepts`; credenciais nunca viram
//! outra linha de comando. A saida do equipamento e dos valores e dado hostil, nunca sintaxe.

mod collector_support;

use std::collections::BTreeMap;

use tarantula_agent::collector::{CollectError, render_action_command};
use tarantula_device_model::{compile, model::Param};

fn example_action() -> (BTreeMap<String, Param>, Vec<String>) {
    let bytes = std::fs::read(format!(
        "{}/../Tarantula-SERVER/models/examples/cli-minimal.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("exemplo");
    let published = compile(&bytes, &|_| None).expect("modelo");
    let action = published.model.actions["set_description"].clone();
    (action.params, action.commands)
}

fn values(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect()
}

fn permissive(max_len: u16) -> BTreeMap<String, Param> {
    BTreeMap::from([
        (
            "text".to_owned(),
            Param::String {
                pattern: ".+".to_owned(),
                max_len,
            },
        ),
        ("n".to_owned(), Param::Integer { min: 1, max: 10 }),
        (
            "mode".to_owned(),
            Param::Enum {
                values: vec!["up".to_owned(), "down".to_owned()],
            },
        ),
        ("flag".to_owned(), Param::Boolean {}),
    ])
}

#[test]
fn valid_values_render_the_declared_commands() {
    let (params, commands) = example_action();
    let given = values(&[
        ("interface", "GigabitEthernet0/1"),
        ("text", "Uplink to core-1"),
    ]);
    let rendered: Vec<String> = commands
        .iter()
        .map(|command| render_action_command(command, &params, &given).expect("renderiza"))
        .collect();
    assert_eq!(
        rendered,
        [
            "configure terminal",
            "interface GigabitEthernet0/1",
            "description Uplink to core-1",
            "end"
        ]
    );
}

#[test]
fn a_value_that_would_start_another_command_is_refused_and_never_echoed_back() {
    let (params, _) = example_action();
    for hostile in [
        "ok\nreload",
        "ok\r\nreload",
        "ok\rreload",
        "ok\0reload",
        "ok\u{1b}[2Jreload",
        "ok\u{202e}reload",
        "ok\u{85}reload",
        "ok; reload",
        "ok `reload`",
        "",
        &"x".repeat(81),
    ] {
        let given = values(&[("interface", "Gi0/1"), ("text", hostile)]);
        let error = render_action_command("description {{text}}", &params, &given)
            .expect_err(&format!("{hostile:?} deveria ser recusado"));
        assert_eq!(error, CollectError::ParamRejected("text".to_owned()));
        let shown = format!("{error} {error:?}");
        assert!(
            !shown.contains("reload") && !shown.contains('\u{1b}'),
            "o erro nao repete o valor"
        );
    }
    let given = values(&[("interface", "Gi0/1\nreload"), ("text", "ok")]);
    assert_eq!(
        render_action_command("interface {{interface}}", &params, &given),
        Err(CollectError::ParamRejected("interface".to_owned()))
    );
}

#[test]
fn the_gate_is_param_accepts_even_when_the_model_pattern_is_permissive() {
    let params = permissive(64);
    let render = |template: &str, pairs: &[(&str, &str)]| {
        render_action_command(template, &params, &values(pairs))
    };
    // `.+` nao casa `\n`, mas o portao e `accepts`: controles/invisiveis sao recusados mesmo se o
    // padrao os admitisse, e o tamanho e o do parametro.
    assert!(render("x {{text}}", &[("text", "a\nb")]).is_err());
    assert!(render("x {{text}}", &[("text", "a\u{200b}b")]).is_err());
    assert!(render("x {{text}}", &[("text", &"a".repeat(65))]).is_err());
    assert_eq!(
        render("x {{text}}", &[("text", "ok")]).as_deref(),
        Ok("x ok")
    );
    // inteiros so em forma canonica e dentro da faixa
    for bad in [
        "0", "11", "05", "+5", "5\n", " 5", "5 ", "1e1", "-0", "0x5", "",
    ] {
        assert!(render("n {{n}}", &[("n", bad)]).is_err(), "{bad:?}");
    }
    assert_eq!(render("n {{n}}", &[("n", "10")]).as_deref(), Ok("n 10"));
    // enum e booleano: so os valores exatos
    assert!(render("m {{mode}}", &[("mode", "UP")]).is_err());
    assert!(render("m {{mode}}", &[("mode", "up ")]).is_err());
    assert_eq!(
        render("m {{mode}}", &[("mode", "down")]).as_deref(),
        Ok("m down")
    );
    assert!(render("f {{flag}}", &[("flag", "yes")]).is_err());
    assert_eq!(
        render("f {{flag}}", &[("flag", "true")]).as_deref(),
        Ok("f true")
    );
}

#[test]
fn placeholders_are_expanded_once_and_unknown_or_missing_ones_fail_closed() {
    let params = permissive(64);
    // O valor que parece um placeholder fica literal: nao ha segunda expansao.
    let out = render_action_command(
        "d {{text}} {{n}}",
        &params,
        &values(&[("text", "{{n}}"), ("n", "3")]),
    );
    assert_eq!(out.as_deref(), Ok("d {{n}} 3"));
    for (template, expected) in [
        (
            "x {{nope}}",
            CollectError::Interpolation("unknown_placeholder"),
        ),
        (
            "x {{text",
            CollectError::Interpolation("placeholder_unterminated"),
        ),
        (
            "x {{A-b}}",
            CollectError::Interpolation("invalid_placeholder_name"),
        ),
        ("x {{text}}", CollectError::ParamRejected("text".to_owned())),
    ] {
        assert_eq!(
            render_action_command(template, &params, &BTreeMap::new()),
            Err(expected),
            "{template}"
        );
    }
    // O texto final tem teto: 20 valores de 256 caracteres nao viram uma linha gigante.
    let big = BTreeMap::from([(
        "text".to_owned(),
        Param::String {
            pattern: ".+".to_owned(),
            max_len: 256,
        },
    )]);
    let template = "{{text}}".repeat(20);
    let value = "a".repeat(256);
    assert_eq!(
        render_action_command(&template, &big, &values(&[("text", &value)])),
        Err(CollectError::Interpolation("rendered_too_long"))
    );
}
