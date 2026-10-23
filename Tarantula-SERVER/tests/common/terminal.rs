//! A scripted terminal for the console flows (no PTY: the real `StdTerminal` is not covered by an
//! automated test, a declared limit). Every prompt is answered by a closure that also sees what
//! was shown so far, so a test can retype the recovery material or compute the TOTP code of a
//! secret the flow just displayed.
#![allow(dead_code)]

use std::io;

use tarantula_server::console::{NOT_INTERACTIVE, Terminal};
use totp_rs::{Algorithm, Builder, Secret};
use zeroize::Zeroizing;

/// What the flow has shown so far.
pub struct Seen<'a> {
    /// Non-secret text (including the prompts it asked): must never contain a secret.
    pub output: &'a str,
    /// Text shown through `print_secret`.
    pub secret_output: &'a str,
}

impl Seen<'_> {
    /// The last recovery material shown (`TARREC-...`).
    pub fn last_material(&self) -> String {
        let start = self
            .secret_output
            .rfind("TARREC-")
            .expect("a shown material");
        self.secret_output[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect()
    }

    /// The base32 key of the last authenticator shown ("Chave manual: ...").
    pub fn totp_key_base32(&self) -> String {
        let marker = "Chave manual: ";
        let start = self.secret_output.rfind(marker).expect("a shown TOTP key") + marker.len();
        self.secret_output[start..]
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric())
            .collect()
    }

    pub fn totp_key(&self) -> Vec<u8> {
        Secret::try_from_base32(self.totp_key_base32())
            .expect("base32 key")
            .as_bytes()
            .to_vec()
    }

    /// The code the displayed authenticator shows at `at`.
    pub fn totp_code(&self, account: &str, at: u64) -> String {
        Builder::new()
            .with_algorithm(Algorithm::SHA1)
            .with_digits(6)
            .with_skew(1)
            .with_step_duration(30)
            .with_secret(self.totp_key())
            .with_issuer(Some("Tarantula".to_owned()))
            .with_account_name(account.to_owned())
            .build()
            .expect("totp")
            .generate(at)
            .to_string()
    }
}

pub type Responder = Box<dyn FnMut(&str, &Seen<'_>) -> Option<String>>;

pub struct FakeTerminal {
    pub interactive: bool,
    pub output: String,
    pub secret_output: String,
    /// Every prompt asked, as `(masked, text)`.
    pub prompts: Vec<(bool, String)>,
    pub clears: usize,
    /// The sequence of terminal events: `secret`, `line:<prompt>`, `masked:<prompt>`, `clear`.
    pub events: Vec<String>,
    responder: Responder,
}

impl FakeTerminal {
    pub fn new(
        interactive: bool,
        responder: impl FnMut(&str, &Seen<'_>) -> Option<String> + 'static,
    ) -> Self {
        Self {
            interactive,
            output: String::new(),
            secret_output: String::new(),
            prompts: Vec::new(),
            clears: 0,
            events: Vec::new(),
            responder: Box::new(responder),
        }
    }

    pub fn asked(&self, fragment: &str) -> bool {
        self.prompts.iter().any(|(_, text)| text.contains(fragment))
    }

    fn answer(&mut self, masked: bool, prompt: &str) -> io::Result<String> {
        self.prompts.push((masked, prompt.to_owned()));
        let seen = Seen {
            output: &self.output,
            secret_output: &self.secret_output,
        };
        (self.responder)(prompt, &seen)
            .ok_or_else(|| io::Error::other(format!("unexpected prompt in the script: {prompt}")))
    }
}

impl Terminal for FakeTerminal {
    fn is_interactive(&self) -> bool {
        self.interactive
    }

    fn print(&mut self, text: &str) -> io::Result<()> {
        self.output.push_str(text);
        Ok(())
    }

    fn print_secret(&mut self, text: &str) -> io::Result<()> {
        if !self.interactive {
            return Err(io::Error::other(NOT_INTERACTIVE));
        }
        self.secret_output.push_str(text);
        self.events.push("secret".to_owned());
        Ok(())
    }

    fn read_line(&mut self, prompt: &str) -> io::Result<String> {
        self.events.push(format!("line:{prompt}"));
        self.answer(false, prompt)
    }

    fn read_secret(&mut self, prompt: &str) -> io::Result<Zeroizing<String>> {
        if !self.interactive {
            return Err(io::Error::other(NOT_INTERACTIVE));
        }
        self.events.push(format!("masked:{prompt}"));
        self.answer(true, prompt).map(Zeroizing::new)
    }

    fn clear_screen(&mut self) -> io::Result<()> {
        self.clears += 1;
        self.events.push("clear".to_owned());
        Ok(())
    }
}

impl FakeTerminal {
    /// The events contain these steps one right after the other (each is a prefix match).
    pub fn has_in_order(&self, steps: &[&str]) -> bool {
        self.events.windows(steps.len()).any(|window| {
            window
                .iter()
                .zip(steps)
                .all(|(event, step)| event.starts_with(step))
        })
    }
}
