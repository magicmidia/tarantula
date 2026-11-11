//! Operations of the `terminal` area (05-T7, v1: read only): the request of a session (and its ticket), the availability,
//! the sessions, the recording, the settings and the read-only credentials. Whatever a terminal session shows is DATA from
//! the equipment: show it as text. The ticket is a secret: it goes in the first frame of the WebSocket, never in a URL.
#![allow(clippy::too_many_arguments)]

use crate::{
    client::{Call, Client, Download},
    error::Result,
    idempotency::Revision,
    models::*,
    operations,
    page::Versioned,
};

impl Client {
    /// Request a read-only terminal session on an asset: the SERVER recalculates everything and returns the session and,
    /// once, its ticket (60 seconds, single use). A repetition of the same key returns the session without the ticket.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn create_terminal_session(
        &self,
        organization_id: &str,
        asset_id: &str,
        body: &TerminalSessionInput,
    ) -> Result<TerminalSessionCreated> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::CREATE_TERMINAL_SESSION)
            .path(&path)
            .json(body)?;
        self.json(call).await
    }

    /// Whether a read terminal could open on an asset, for whoever asks (information, never authorization).
    pub async fn get_terminal_availability(
        &self,
        organization_id: &str,
        asset_id: &str,
    ) -> Result<TerminalAvailability> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::GET_TERMINAL_AVAILABILITY).path(&path);
        self.json(call).await
    }

    /// The read-only credentials of the terminal of an asset (administrator).
    pub async fn get_terminal_credentials(
        &self,
        organization_id: &str,
        asset_id: &str,
    ) -> Result<Versioned<TerminalCredentials>> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::GET_TERMINAL_CREDENTIALS).path(&path);
        self.versioned(call).await
    }

    /// Declare the read-only credentials of the terminal of an asset (administrator; the declaration and a fresh TOTP code).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn put_terminal_credentials(
        &self,
        organization_id: &str,
        asset_id: &str,
        revision: &Revision,
        body: &TerminalCredentialsInput,
    ) -> Result<Versioned<TerminalCredentials>> {
        let path = [organization_id, asset_id];
        let call = Call::new(&operations::PUT_TERMINAL_CREDENTIALS)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// List the terminal sessions (an operator sees only its own).
    pub async fn list_terminal_sessions(
        &self,
        organization_id: &str,
        query: &ListTerminalSessionsQuery,
    ) -> Result<TerminalSessionPage> {
        let path = [organization_id];
        let call = Call::new(&operations::LIST_TERMINAL_SESSIONS)
            .path(&path)
            .query(query.pairs());
        self.json(call).await
    }

    /// One terminal session.
    pub async fn get_terminal_session(
        &self,
        organization_id: &str,
        session_id: &str,
    ) -> Result<TerminalSession> {
        let path = [organization_id, session_id];
        let call = Call::new(&operations::GET_TERMINAL_SESSION).path(&path);
        self.json(call).await
    }

    /// End a terminal session (the owner, or an administrator for somebody else's): `closing` while the relay closes it.
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn close_terminal_session(
        &self,
        organization_id: &str,
        session_id: &str,
    ) -> Result<TerminalSessionClosing> {
        let path = [organization_id, session_id];
        let call = Call::new(&operations::CLOSE_TERMINAL_SESSION).path(&path);
        self.json(call).await
    }

    /// Download the recording of a session as NDJSON (administrator; audited before the first byte).
    pub async fn download_terminal_recording(
        &self,
        organization_id: &str,
        session_id: &str,
    ) -> Result<Download> {
        let path = [organization_id, session_id];
        let call = Call::new(&operations::DOWNLOAD_TERMINAL_RECORDING).path(&path);
        self.open(call).await
    }

    /// The terminal settings of the organization (administrator).
    pub async fn get_terminal_settings(
        &self,
        organization_id: &str,
    ) -> Result<Versioned<TerminalSettings>> {
        let path = [organization_id];
        let call = Call::new(&operations::GET_TERMINAL_SETTINGS).path(&path);
        self.versioned(call).await
    }

    /// Change the terminal settings of the organization (administrator; ON of Telnet or recording needs a TOTP code).
    ///
    /// Mutation: carries an `Idempotency-Key`, generated once and reused in every repetition.
    pub async fn put_terminal_settings(
        &self,
        organization_id: &str,
        revision: &Revision,
        body: &TerminalSettingsInput,
    ) -> Result<Versioned<TerminalSettings>> {
        let path = [organization_id];
        let call = Call::new(&operations::PUT_TERMINAL_SETTINGS)
            .path(&path)
            .if_match(revision)
            .json(body)?;
        self.versioned(call).await
    }

    /// Where the WebSocket of the terminal is (`GET /terminal/ws`). A REST client does not speak WebSocket: this sends
    /// nothing, it says where to connect (`wss://` for `https`, `ws://` for the loopback `http`) and with which
    /// subprotocol; the caller opens the socket and sends the ticket as the first frame.
    pub async fn connect_terminal_web_socket(&self) -> Result<TerminalWebSocket> {
        let origin = self.origin();
        let rest = origin
            .strip_prefix("https://")
            .map(|rest| ("wss://", rest))
            .or_else(|| origin.strip_prefix("http://").map(|rest| ("ws://", rest)));
        let (scheme, host) = rest.ok_or(crate::error::Error::InvalidInput(
            "the origin of the client is not http or https",
        ))?;
        let _ = &operations::CONNECT_TERMINAL_WEB_SOCKET;
        Ok(TerminalWebSocket {
            url: format!("{scheme}{host}/api/v1/terminal/ws"),
            subprotocol: "tarantula.terminal.v1",
        })
    }
}
