use tarantula_server::auth::normalize_username;

#[test]
fn normalization_trims_ends_and_lowercases() {
    assert_eq!(normalize_username("  Lab.Admin  "), "lab.admin");
    assert_eq!(normalize_username("ADMIN"), "admin");
    assert_eq!(normalize_username("\tAdmin\r\n"), "admin");
}

#[test]
fn normalization_keeps_inner_characters_and_is_idempotent() {
    // Inner whitespace is not an end space and must survive, so it can still be rejected by format validation.
    assert_eq!(normalize_username(" a  b "), "a  b");
    for sample in ["  Ana.Silva ", "ÁLVARO", "İstanbul", "ΣΑΣ", "k\u{212A}ali"] {
        let once = normalize_username(sample);
        assert_eq!(normalize_username(&once), once, "{sample:?}");
    }
}

#[test]
fn normalization_of_blank_input_is_empty_so_callers_reject_it() {
    assert_eq!(normalize_username("   \t "), "");
    assert_eq!(normalize_username(""), "");
}

#[test]
fn bootstrap_login_follows_the_same_rules_as_the_login_endpoint() {
    use tarantula_server::bootstrap::normalized_login;
    // Typed form is normalized first, so the stored value is exactly what the user can type at login.
    assert_eq!(normalized_login("  Lab.Admin ").as_deref(), Ok("lab.admin"));
    assert_eq!(normalized_login("a-b_c.9").as_deref(), Ok("a-b_c.9"));
    for rejected in [
        "",
        "  ",
        "ab",
        "-abc",
        ".abc",
        "_abc",
        "ana silva",
        "ana@corp",
        "josé",
        "a/b",
        &"x".repeat(65),
    ] {
        assert!(
            normalized_login(rejected).is_err(),
            "{rejected:?} must be rejected"
        );
    }
    assert!(normalized_login(&"y".repeat(64)).is_ok());
    assert!(normalized_login(&"y".repeat(70)).is_err());
}
