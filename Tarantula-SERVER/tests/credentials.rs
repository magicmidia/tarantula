use tarantula_server::credentials::{
    decrypt_totp_secret, encrypt_totp_secret, hash_password, verify_password, verify_totp,
};
use totp_rs::{Algorithm, Builder};

#[test]
fn password_hash_uses_selected_argon2id_profile_and_rejects_wrong_password() {
    let encoded = hash_password("correct horse battery staple").expect("valid password");

    assert!(encoded.starts_with("$argon2id$v=19$m=65536,t=2,p=1$"));
    assert!(verify_password("correct horse battery staple", &encoded));
    assert!(!verify_password("incorrect password", &encoded));
}

#[test]
fn password_verification_rejects_unbounded_phc_parameters() {
    let malicious = "$argon2id$v=19$m=4294967295,t=2,p=1$c2FsdHNhbHRzYWx0c2FsdA$eHh4";
    assert!(!verify_password("correct horse battery staple", malicious));
}

#[test]
fn totp_secret_is_authenticated_encrypted_data() {
    let key = [0x42_u8; 32];
    let plaintext = [0x24_u8; 20];
    let ciphertext = encrypt_totp_secret(&key, &plaintext).expect("seal secret");

    assert!(
        !ciphertext
            .windows(plaintext.len())
            .any(|part| part == plaintext)
    );
    let decrypted = decrypt_totp_secret(&key, &ciphertext).expect("open secret");
    assert_eq!(decrypted.as_slice(), plaintext);

    let mut tampered = ciphertext;
    tampered[12] ^= 1;
    assert!(decrypt_totp_secret(&key, &tampered).is_err());
}

#[test]
fn totp_replay_is_rejected_using_the_persisted_step() {
    let totp = Builder::new()
        .with_algorithm(Algorithm::SHA1)
        .with_digits(6)
        .with_skew(1)
        .with_step_duration(30)
        .with_secret(vec![0x11; 20])
        .with_issuer(Some("Tarantula"))
        .with_account_name("admin")
        .build()
        .expect("approved TOTP profile");
    let code = totp.generate(300).to_string();

    assert_eq!(verify_totp(&totp, &code, 300, -1), Some(10));
    assert_eq!(verify_totp(&totp, &code, 300, 10), None);
    assert_eq!(verify_totp(&totp, "invalid", 300, -1), None);
}
