use tarantula_server::password_policy::{PasswordPolicyError, validate_password};

#[test]
fn requires_fifteen_characters_without_composition_rules() {
    assert_eq!(
        validate_password("short123!"),
        Err(PasswordPolicyError::TooShort)
    );
    assert_eq!(validate_password("correct horse battery"), Ok(()));
}

#[test]
fn accepts_long_passphrases_and_rejects_values_over_documented_limit() {
    assert_eq!(validate_password(&"a".repeat(64)), Ok(()));
    assert_eq!(
        validate_password(&"a".repeat(1025)),
        Err(PasswordPolicyError::TooLong)
    );
}
