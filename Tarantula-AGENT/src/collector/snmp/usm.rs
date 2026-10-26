//! USM (RFC 3414) sobre `ring` + `aes` (RustCrypto, ja no lockfile via rkik-nts): localizacao de
//! chaves, HMAC-SHA-1-96 (RFC 3414), HMAC-SHA-256-192 (RFC 7860) e AES-128-CFB (RFC 3826), mais a
//! janela de tempo. Nenhum segredo entra em `Debug`/erro; chaves ficam em `Zeroizing`.
//!
//! Limite conhecido: `ring::hmac::Key` guarda a propria copia da chave e nao a zera ao descartar
//! (o `Zeroizing` cobre as copias deste modulo, nao a interna da `ring`).

use std::fmt;

use aes::{
    Aes128, Block,
    cipher::{BlockEncrypt, KeyInit},
};
use ring::{digest, hmac};
use zeroize::Zeroizing;

/// RFC 3414 §11.2: senha de pelo menos 8 caracteres (RFC 3414 recomenda; aqui e obrigatorio).
pub const MIN_PASSWORD_LEN: usize = 8;
/// RFC 3414 §2.2.3 / 3.2: janela de 150 s.
pub const TIME_WINDOW_SECS: u32 = 150;
/// `snmpEngineBoots` nesse valor significa "congelado": toda mensagem e recusada.
pub const MAX_ENGINE_BOOTS: u32 = 2_147_483_647;
const KEY_EXPANSION: usize = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthProto {
    /// HMAC-SHA-1-96 (RFC 3414).
    Sha1,
    /// HMAC-SHA-256-192 (RFC 7860).
    Sha256,
}

impl AuthProto {
    pub fn mac_len(self) -> usize {
        match self {
            Self::Sha1 => 12,
            Self::Sha256 => 24,
        }
    }

    fn digest(self) -> &'static digest::Algorithm {
        match self {
            Self::Sha1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => &digest::SHA256,
        }
    }

    fn hmac(self) -> hmac::Algorithm {
        match self {
            Self::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
            Self::Sha256 => hmac::HMAC_SHA256,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityLevel {
    NoAuthNoPriv,
    AuthNoPriv,
    AuthPriv,
}

impl SecurityLevel {
    pub fn flags(self) -> u8 {
        match self {
            Self::NoAuthNoPriv => 0,
            Self::AuthNoPriv => super::pdu::FLAG_AUTH,
            Self::AuthPriv => super::pdu::FLAG_AUTH | super::pdu::FLAG_PRIV,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsmError {
    PasswordTooShort,
    EmptyUser,
}

/// Chave de usuario NAO localizada (`Ku`): a expansao de 1 MiB e o passo caro; fica no
/// credencial e e reaproveitada para qualquer engine ID.
pub struct UsmSecret {
    proto: AuthProto,
    ku: Zeroizing<Vec<u8>>,
}

/// Usuario USM. `Debug` nao mostra nome de seguranca de forma alguma alem do nivel.
pub struct UsmCredentials {
    pub(crate) user: Vec<u8>,
    pub(crate) level: SecurityLevel,
    pub(crate) auth: Option<UsmSecret>,
    pub(crate) privacy: Option<UsmSecret>,
}

impl fmt::Debug for UsmCredentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UsmCredentials")
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

impl UsmCredentials {
    /// authPriv: o padrao do produto. A senha de privacidade usa o MESMO hash da autenticacao.
    pub fn auth_priv(
        user: &str,
        proto: AuthProto,
        auth_password: &str,
        priv_password: &str,
    ) -> Result<Self, UsmError> {
        check_user(user)?;
        Ok(Self {
            user: user.as_bytes().to_vec(),
            level: SecurityLevel::AuthPriv,
            auth: Some(secret(proto, auth_password)?),
            privacy: Some(secret(proto, priv_password)?),
        })
    }

    /// authNoPriv: baixa seguranca (sem confidencialidade); exige opt-in na politica do cliente.
    pub fn auth_no_priv(
        user: &str,
        proto: AuthProto,
        auth_password: &str,
    ) -> Result<Self, UsmError> {
        check_user(user)?;
        Ok(Self {
            user: user.as_bytes().to_vec(),
            level: SecurityLevel::AuthNoPriv,
            auth: Some(secret(proto, auth_password)?),
            privacy: None,
        })
    }

    /// noAuthNoPriv: sem protecao alguma; exige opt-in na politica do cliente.
    pub fn no_auth_no_priv(user: &str) -> Result<Self, UsmError> {
        check_user(user)?;
        Ok(Self {
            user: user.as_bytes().to_vec(),
            level: SecurityLevel::NoAuthNoPriv,
            auth: None,
            privacy: None,
        })
    }

    pub fn level(&self) -> SecurityLevel {
        self.level
    }

    pub(crate) fn proto(&self) -> Option<AuthProto> {
        self.auth.as_ref().map(|auth| auth.proto)
    }

    /// Localiza as chaves para um engine ID (barato; a expansao ja foi feita).
    pub(crate) fn localize(&self, engine_id: &[u8]) -> Localized {
        Localized {
            auth: self
                .auth
                .as_ref()
                .map(|s| (s.proto, localize(s.proto, &s.ku, engine_id))),
            privacy: self.privacy.as_ref().map(|s| {
                let key = localize(s.proto, &s.ku, engine_id);
                let mut aes = Zeroizing::new([0u8; 16]);
                aes.copy_from_slice(&key[..16]);
                aes
            }),
        }
    }
}

fn check_user(user: &str) -> Result<(), UsmError> {
    if user.is_empty() || user.len() > 32 {
        Err(UsmError::EmptyUser)
    } else {
        Ok(())
    }
}

fn secret(proto: AuthProto, password: &str) -> Result<UsmSecret, UsmError> {
    Ok(UsmSecret {
        proto,
        ku: password_to_key(proto, password.as_bytes())?,
    })
}

/// Chaves ja localizadas para um engine ID.
pub(crate) struct Localized {
    auth: Option<(AuthProto, Zeroizing<Vec<u8>>)>,
    privacy: Option<Zeroizing<[u8; 16]>>,
}

impl Localized {
    pub(crate) fn sign(&self, message: &[u8]) -> Option<Vec<u8>> {
        self.auth
            .as_ref()
            .map(|(proto, key)| mac(*proto, key, message))
    }

    /// Verifica o MAC de `datagram` com o campo `auth_range` zerado; comparacao em tempo constante.
    pub(crate) fn verify(&self, datagram: &[u8], auth_range: &std::ops::Range<usize>) -> bool {
        let Some((proto, key)) = &self.auth else {
            return false;
        };
        if auth_range.len() != proto.mac_len() || auth_range.end > datagram.len() {
            return false;
        }
        let mut zeroed = datagram.to_vec();
        zeroed[auth_range.clone()].fill(0);
        ct_eq(&mac(*proto, key, &zeroed), &datagram[auth_range.clone()])
    }

    pub(crate) fn privacy_key(&self) -> Option<&[u8; 16]> {
        self.privacy.as_deref()
    }
}

/// RFC 3414 A.2: `Ku` = hash de 1 MiB da senha repetida ciclicamente.
pub fn password_to_key(proto: AuthProto, password: &[u8]) -> Result<Zeroizing<Vec<u8>>, UsmError> {
    // senha curta e recusada aqui tambem: a expansao cicla sobre a senha (vazia = divisao por zero)
    if password.len() < MIN_PASSWORD_LEN {
        return Err(UsmError::PasswordTooShort);
    }
    let mut context = digest::Context::new(proto.digest());
    let mut block = Zeroizing::new([0u8; 64]);
    let mut index = 0;
    for _ in 0..KEY_EXPANSION / 64 {
        for byte in block.iter_mut() {
            *byte = password[index];
            index = (index + 1) % password.len();
        }
        context.update(&block[..]);
    }
    Ok(Zeroizing::new(context.finish().as_ref().to_vec()))
}

/// RFC 3414 A.2.2: `Kul` = hash(Ku || engineID || Ku).
pub fn localize(proto: AuthProto, ku: &[u8], engine_id: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut context = digest::Context::new(proto.digest());
    context.update(ku);
    context.update(engine_id);
    context.update(ku);
    Zeroizing::new(context.finish().as_ref().to_vec())
}

/// Comparacao em tempo constante (o tempo nao depende de onde os valores diferem); `ring` so
/// compara tags de tamanho inteiro e o USM trunca o MAC.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
        && std::hint::black_box(a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y))) == 0
}

/// MAC truncado ao tamanho do protocolo (12 ou 24 octetos).
pub fn mac(proto: AuthProto, key: &[u8], message: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(proto.hmac(), key);
    hmac::sign(&key, message).as_ref()[..proto.mac_len()].to_vec()
}

// ----------------------------------------------------------------------------------------------
// AES-128-CFB (RFC 3826): feedback de 128 bits sobre o bloco AES.
// ----------------------------------------------------------------------------------------------

/// IV = boots(4) || time(4) || salt(8), tudo big-endian.
pub fn privacy_iv(boots: u32, time: u32, salt: &[u8; 8]) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[..4].copy_from_slice(&boots.to_be_bytes());
    iv[4..8].copy_from_slice(&time.to_be_bytes());
    iv[8..].copy_from_slice(salt);
    iv
}

pub fn cfb128_encrypt(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
    cfb128(key, iv, data, true);
}

pub fn cfb128_decrypt(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8]) {
    cfb128(key, iv, data, false);
}

fn cfb128(key: &[u8; 16], iv: &[u8; 16], data: &mut [u8], encrypt: bool) {
    let cipher = Aes128::new(&(*key).into());
    let mut feedback = *iv;
    for chunk in data.chunks_mut(16) {
        let mut stream = Block::from(feedback);
        cipher.encrypt_block(&mut stream);
        let mut next = feedback;
        for (index, byte) in chunk.iter_mut().enumerate() {
            if !encrypt {
                next[index] = *byte;
            }
            *byte ^= stream[index];
            if encrypt {
                next[index] = *byte;
            }
        }
        feedback = next;
    }
}

// ----------------------------------------------------------------------------------------------
// Janela de tempo (RFC 3414 §3.2 passo 7)
// ----------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    /// Dentro da janela; `advance` = os valores da mensagem sao mais novos (atualizar a copia local).
    Inside {
        advance: bool,
    },
    Outside,
}

/// `known_*` = nossa nocao do tempo do motor remoto AGORA; `msg_*` = o que a mensagem
/// AUTENTICADA trouxe. Fora da janela: boots congelado ou menor, ou mesmo boots e tempo mais de
/// 150 s atras. (Mensagem com tempo adiantado e aceita, como no RFC, e atualiza a copia.)
pub fn check_window(known_boots: u32, known_time: u32, msg_boots: u32, msg_time: u32) -> Window {
    if msg_boots == MAX_ENGINE_BOOTS || msg_boots < known_boots {
        return Window::Outside;
    }
    if msg_boots > known_boots {
        return Window::Inside { advance: true };
    }
    if msg_time < known_time.saturating_sub(TIME_WINDOW_SECS) {
        return Window::Outside;
    }
    Window::Inside {
        advance: msg_time > known_time,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        let compact: String = text.split_whitespace().collect();
        (0..compact.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&compact[i..i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 3414 A.3.2: senha "maplesyrup", engine ID 00..00 02, SHA-1.
    #[test]
    fn rfc3414_sha1_key_localization_vector() {
        let ku = password_to_key(AuthProto::Sha1, b"maplesyrup").unwrap();
        assert_eq!(
            &ku[..],
            hex("9f b5 cc 03 81 49 7b 37 93 52 89 39 ff 78 8d 5d 79 14 52 11")
        );
        let engine = hex("00 00 00 00 00 00 00 00 00 00 00 02");
        let kul = localize(AuthProto::Sha1, &ku, &engine);
        assert_eq!(
            &kul[..],
            hex("66 95 fe bc 92 88 e3 62 82 23 5f c7 15 1f 12 84 97 b3 8f 3f")
        );
    }

    /// RFC 2202 caso 1 (HMAC-SHA-1) truncado a 96 bits; RFC 4231 caso 1 (HMAC-SHA-256) a 192 bits.
    #[test]
    fn hmac_vectors_truncated_to_usm_lengths() {
        let key = [0x0b; 20];
        assert_eq!(
            mac(AuthProto::Sha1, &key, b"Hi There"),
            hex("b617318655057264e28bc0b6")
        );
        assert_eq!(
            mac(AuthProto::Sha256, &key, b"Hi There"),
            hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da7")
        );
    }

    /// NIST SP 800-38A F.3.13 (CFB128-AES128).
    #[test]
    fn cfb128_nist_vector_both_directions() {
        let key: [u8; 16] = hex("2b7e151628aed2a6abf7158809cf4f3c").try_into().unwrap();
        let iv: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
        let plain = hex(
            "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51 \
             30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710",
        );
        let expected = hex(
            "3b3fd92eb72dad20333449f8e83cfb4a c8a64537a0b3a93fcde3cdad9f1ce58b \
             26751f67a3cbb140b1808cf187a4f4df c04b05357c5d1c0eeac4c66f9ff7f2e6",
        );
        let mut data = plain.clone();
        cfb128_encrypt(&key, &iv, &mut data);
        assert_eq!(data, expected);
        cfb128_decrypt(&key, &iv, &mut data);
        assert_eq!(data, plain);
        // comprimento que nao e multiplo de 16 (SNMP nao tem preenchimento)
        let mut odd = plain[..21].to_vec();
        cfb128_encrypt(&key, &iv, &mut odd);
        assert_eq!(odd, expected[..21]);
        cfb128_decrypt(&key, &iv, &mut odd);
        assert_eq!(odd, plain[..21]);
    }

    #[test]
    fn window_rules() {
        assert_eq!(
            check_window(5, 1000, 5, 1000),
            Window::Inside { advance: false }
        );
        assert_eq!(
            check_window(5, 1000, 5, 850),
            Window::Inside { advance: false }
        );
        assert_eq!(check_window(5, 1000, 5, 849), Window::Outside);
        assert_eq!(
            check_window(5, 1000, 5, 4000),
            Window::Inside { advance: true }
        );
        assert_eq!(
            check_window(5, 1000, 6, 1),
            Window::Inside { advance: true }
        );
        assert_eq!(check_window(5, 1000, 4, 99_999), Window::Outside);
        assert_eq!(
            check_window(5, 1000, MAX_ENGINE_BOOTS, 1000),
            Window::Outside
        );
        assert_eq!(check_window(0, 10, 0, 0), Window::Inside { advance: false });
    }

    #[test]
    fn key_derivation_refuses_short_or_empty_passwords_instead_of_panicking() {
        for password in [&b""[..], b"1234567"] {
            assert_eq!(
                password_to_key(AuthProto::Sha1, password).unwrap_err(),
                UsmError::PasswordTooShort
            );
        }
        assert!(password_to_key(AuthProto::Sha256, b"12345678").is_ok());
    }

    #[test]
    fn short_password_and_priv_rules() {
        assert_eq!(
            UsmCredentials::auth_priv("u", AuthProto::Sha1, "1234567", "12345678").unwrap_err(),
            UsmError::PasswordTooShort
        );
        assert_eq!(
            UsmCredentials::auth_priv("u", AuthProto::Sha1, "12345678", "1234567").unwrap_err(),
            UsmError::PasswordTooShort
        );
        assert!(UsmCredentials::auth_priv("u", AuthProto::Sha1, "12345678", "12345678").is_ok());
    }
}
