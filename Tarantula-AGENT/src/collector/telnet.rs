//! Transporte Telnet legado do AGENT (OND-03, 03-T6, DEC-038). Implementa `Transport` sobre
//! qualquer fluxo assincrono de bytes; o motor de coleta (03-T4) nao muda.
//!
//! **Aviso de seguranca:** Telnet NAO tem criptografia. Usuario, senha, comandos e a configuracao
//! lida trafegam em claro (RFC 4248). So se usa em rede de gestao confiavel, nos ativos legados
//! em que a organizacao E o ativo o habilitaram (`TransportPolicy`); cada sessao aberta registra
//! `telnet_cleartext_session` em nivel `warn`.
//!
//! Contrato:
//! * **politica**: `TelnetTransport::new`/`connect` recusam abrir quando a politica recebida (o
//!   pacote/job do SERVER) nao tem os DOIS interruptores ligados; `connect` recusa ANTES de tocar a
//!   rede. Habilitar o transporte nao concede permissao de operacao (DEC-038/DEC-074): isso e do
//!   SERVER/grant, nao deste modulo;
//! * **negociacao minima RFC 854/855** sem dependencia: aceita so `ECHO` e `SGA` do lado do
//!   equipamento e `SGA` do nosso lado; recusa `NAWS`, `TTYPE`, binario e qualquer opcao
//!   desconhecida (`WONT`/`DONT`), sempre uma unica vez por opcao e direcao (sem lacos de resposta);
//! * **entrada hostil**: sequencia `IAC` malformada, subnegociacao acima do teto, enxurrada de
//!   controle sem dados e excesso de respostas viram erro tipado (sem panico, sem acumular
//!   memoria); `IAC IAC` e o byte 255 literal; `CR NUL` e `CR`; a sessao que falha fica fechada;
//! * **cancel-safety**: `read_chunk` so consome do soquete bytes que ja processou por inteiro (o
//!   estado do analisador vive no transporte) e as escritas ficam numa fila que `write` (seguro ao
//!   cancelamento) esvazia aos poucos; cancelar qualquer metodo nao perde nem repete byte;
//! * **segredos**: os argumentos de `send_line`/`send_key` e os dados recebidos nunca vao a log,
//!   erro ou `Debug`; os erros sao codigos estaticos (`TransportError::Io`).

use std::{collections::VecDeque, fmt, net::SocketAddr, time::Duration};

use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    time::{Instant, timeout, timeout_at},
};

use super::{Transport, TransportError};
use crate::log::{Field, Logger};

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const NOP: u8 = 241;
const GA: u8 = 249;

const OPT_ECHO: u8 = 1;
const OPT_SGA: u8 = 3;

/// Corpo maximo de uma subnegociacao (as que aceitamos nao precisam de mais; nenhuma e usada).
pub const MAX_SUBNEGOTIATION: usize = 256;
/// Respostas de negociacao por sessao. Uma por opcao e direcao ja limita a ~1 000 bytes; este teto
/// pega o equipamento que alterna `WILL`/`WONT` sem parar.
pub const MAX_NEGOTIATION_REPLIES: usize = 1_024;
/// Bytes de controle seguidos sem nenhum dado: acima disto a sessao e abandonada.
pub const MAX_CONTROL_RUN: usize = 64 * 1024;
/// Tamanho maximo de uma linha enviada (o motor ja limita a 4 096 bytes).
pub const MAX_LINE_BYTES: usize = 4_096;
const MAX_KEY_BYTES: usize = 64;
const READ_BUF: usize = 4_096;

/// Os dois interruptores que o SERVER entrega no pacote/job (DEC-038). O padrao e desligado; campo
/// ausente na leitura tambem e desligado. Os DOIS vem separados (nao um "permitido" pronto): o AGENT
/// confere de novo, e um so ligado nunca basta.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct TransportPolicy {
    pub telnet_organization_enabled: bool,
    pub telnet_asset_enabled: bool,
}

impl TransportPolicy {
    /// Telnet so e permitido com organizacao E ativo habilitados (mesma regra do SERVER).
    pub fn telnet_allowed(&self) -> bool {
        self.telnet_organization_enabled && self.telnet_asset_enabled
    }
}

/// Defeito de protocolo; vira `TransportError::Io(codigo)` com texto estatico.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IacError {
    /// Byte invalido depois de `IAC`, ou `IAC` inesperado dentro de uma subnegociacao.
    Malformed,
    SubnegotiationTooLong,
    NegotiationLimit,
    ControlFlood,
}

impl IacError {
    pub fn code(self) -> &'static str {
        match self {
            Self::Malformed => "telnet_malformed",
            Self::SubnegotiationTooLong => "telnet_subnegotiation_too_long",
            Self::NegotiationLimit => "telnet_negotiation_limit",
            Self::ControlFlood => "telnet_control_flood",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Data,
    Iac,
    Negotiate(u8),
    SbOption,
    SbBody,
    SbIac,
}

// Bits do estado por opcao.
const HIM_ON: u8 = 1;
const US_ON: u8 = 2;
const HIM_REFUSED: u8 = 4;
const US_REFUSED: u8 = 8;

/// Analisador incremental de Telnet. Alimentado por pedacos de qualquer tamanho (a sequencia pode
/// ser cortada em qualquer byte); entrega os dados decodificados e as respostas de negociacao.
pub struct IacParser {
    state: State,
    after_cr: bool,
    subnegotiation: usize,
    control_run: usize,
    replies: usize,
    options: [u8; 256],
}

impl Default for IacParser {
    fn default() -> Self {
        Self::new()
    }
}

impl IacParser {
    pub fn new() -> Self {
        Self {
            state: State::Data,
            after_cr: false,
            subnegotiation: 0,
            control_run: 0,
            replies: 0,
            options: [0; 256],
        }
    }

    /// Processa `input` inteiro. Em `Err` o analisador nao deve mais ser usado (o transporte fecha).
    pub fn feed(
        &mut self,
        input: &[u8],
        data: &mut Vec<u8>,
        replies: &mut Vec<u8>,
    ) -> Result<(), IacError> {
        for &byte in input {
            match self.state {
                State::Data => {
                    if byte == IAC {
                        self.after_cr = false;
                        self.control(1)?;
                        self.state = State::Iac;
                    } else if byte == 0 && self.after_cr {
                        // NVT: `CR NUL` e um CR sozinho.
                        self.after_cr = false;
                        self.control(1)?;
                    } else {
                        self.after_cr = byte == b'\r';
                        self.control_run = 0;
                        data.push(byte);
                    }
                }
                State::Iac => {
                    self.control(1)?;
                    match byte {
                        IAC => {
                            self.control_run = 0;
                            data.push(IAC);
                            self.state = State::Data;
                        }
                        WILL | WONT | DO | DONT => self.state = State::Negotiate(byte),
                        SB => self.state = State::SbOption,
                        NOP..=GA => self.state = State::Data,
                        _ => return Err(IacError::Malformed),
                    }
                }
                State::Negotiate(command) => {
                    self.control(1)?;
                    self.negotiate(command, byte, replies)?;
                    self.state = State::Data;
                }
                State::SbOption => {
                    self.control(1)?;
                    self.subnegotiation = 0;
                    self.state = State::SbBody;
                }
                State::SbBody => {
                    self.control(1)?;
                    if byte == IAC {
                        self.state = State::SbIac;
                    } else {
                        self.subnegotiation_byte()?;
                    }
                }
                State::SbIac => {
                    self.control(1)?;
                    match byte {
                        SE => self.state = State::Data,
                        IAC => {
                            self.subnegotiation_byte()?;
                            self.state = State::SbBody;
                        }
                        _ => return Err(IacError::Malformed),
                    }
                }
            }
        }
        Ok(())
    }

    fn control(&mut self, bytes: usize) -> Result<(), IacError> {
        self.control_run += bytes;
        if self.control_run > MAX_CONTROL_RUN {
            Err(IacError::ControlFlood)
        } else {
            Ok(())
        }
    }

    fn subnegotiation_byte(&mut self) -> Result<(), IacError> {
        self.subnegotiation += 1;
        if self.subnegotiation > MAX_SUBNEGOTIATION {
            Err(IacError::SubnegotiationTooLong)
        } else {
            Ok(())
        }
    }

    /// Politica fixa: aceita `ECHO`/`SGA` do equipamento e `SGA` nosso; o resto e recusado. Responde
    /// so quando o estado muda (ou na primeira recusa): nunca ha troca infinita de respostas.
    fn negotiate(
        &mut self,
        command: u8,
        option: u8,
        replies: &mut Vec<u8>,
    ) -> Result<(), IacError> {
        let state = &mut self.options[usize::from(option)];
        let reply = match command {
            WILL if matches!(option, OPT_ECHO | OPT_SGA) => (*state & HIM_ON == 0).then(|| {
                *state |= HIM_ON;
                DO
            }),
            WILL => (*state & HIM_REFUSED == 0).then(|| {
                *state |= HIM_REFUSED;
                DONT
            }),
            DO if option == OPT_SGA => (*state & US_ON == 0).then(|| {
                *state |= US_ON;
                WILL
            }),
            DO => (*state & US_REFUSED == 0).then(|| {
                *state |= US_REFUSED;
                WONT
            }),
            WONT => (*state & HIM_ON != 0).then(|| {
                *state &= !HIM_ON;
                DONT
            }),
            DONT => (*state & US_ON != 0).then(|| {
                *state &= !US_ON;
                WONT
            }),
            _ => None,
        };
        if let Some(verb) = reply {
            self.replies += 1;
            if self.replies > MAX_NEGOTIATION_REPLIES {
                return Err(IacError::NegotiationLimit);
            }
            replies.extend_from_slice(&[IAC, verb, option]);
        }
        Ok(())
    }
}

/// Limites de tempo do transporte (o motor impoe os dele por cima).
#[derive(Clone, Copy, Debug)]
pub struct TelnetConfig {
    pub connect_timeout: Duration,
    pub write_timeout: Duration,
}

impl Default for TelnetConfig {
    fn default() -> Self {
        Self {
            connect_timeout: Duration::from_secs(10),
            write_timeout: Duration::from_secs(10),
        }
    }
}

pub struct TelnetTransport<S> {
    stream: S,
    parser: IacParser,
    /// Dados ja decodificados e ainda nao entregues ao motor.
    ready: VecDeque<u8>,
    /// Bytes a enviar (respostas de negociacao e linhas); esvaziados por `write` seguro ao cancelamento.
    out: Vec<u8>,
    eof: bool,
    failed: Option<TransportError>,
    write_timeout: Duration,
    logger: Logger,
}

impl<S> fmt::Debug for TelnetTransport<S> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("TelnetTransport(..)")
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> TelnetTransport<S> {
    /// Envolve um fluxo ja conectado. Recusa (`telnet_not_allowed`) sem a politica completa e
    /// registra o aviso de texto claro. `peer` e so o rotulo do destino para o log (nunca segredo).
    pub fn new(
        stream: S,
        policy: &TransportPolicy,
        peer: &str,
        logger: &Logger,
        config: TelnetConfig,
    ) -> Result<Self, TransportError> {
        if !policy.telnet_allowed() {
            return Err(TransportError::Io("telnet_not_allowed"));
        }
        logger.warn(
            "telnet_cleartext_session",
            &[
                ("peer", Field::Str(peer)),
                ("risk", Field::Str("credentials_and_data_in_clear")),
            ],
        );
        Ok(Self {
            stream,
            parser: IacParser::new(),
            ready: VecDeque::new(),
            out: Vec::new(),
            eof: false,
            failed: None,
            write_timeout: config.write_timeout,
            logger: logger.clone(),
        })
    }

    fn fail(&mut self, error: TransportError) -> TransportError {
        self.failed = Some(error);
        error
    }

    fn accept(&mut self, raw: &[u8]) -> Result<(), TransportError> {
        let mut data = Vec::with_capacity(raw.len());
        match self.parser.feed(raw, &mut data, &mut self.out) {
            Ok(()) => {
                self.ready.extend(data);
                Ok(())
            }
            Err(error) => {
                self.logger.warn(
                    "telnet_protocol_violation",
                    &[("code", Field::Str(error.code()))],
                );
                Err(self.fail(TransportError::Io(error.code())))
            }
        }
    }

    /// Esvazia a fila. Cada `write` cancelado nao escreve nada; o que foi escrito sai da fila na
    /// mesma passada sincrona, entao uma desistencia no meio nunca repete nem perde byte.
    async fn flush(&mut self) -> Result<(), TransportError> {
        while !self.out.is_empty() {
            let result = timeout(self.write_timeout, self.stream.write(&self.out)).await;
            match result {
                Ok(Ok(0)) | Ok(Err(_)) => return Err(self.fail(TransportError::Io("telnet_io"))),
                Ok(Ok(written)) => {
                    self.out.drain(..written);
                }
                Err(_) => return Err(self.fail(TransportError::Io("telnet_write_timeout"))),
            }
        }
        Ok(())
    }

    fn check_open(&self) -> Result<(), TransportError> {
        self.failed.map_or(Ok(()), Err)
    }
}

impl TelnetTransport<TcpStream> {
    /// Conecta e abre a sessao. A politica e conferida ANTES de qualquer atividade de rede.
    pub async fn connect(
        address: SocketAddr,
        policy: &TransportPolicy,
        logger: &Logger,
        config: TelnetConfig,
    ) -> Result<Self, TransportError> {
        if !policy.telnet_allowed() {
            return Err(TransportError::Io("telnet_not_allowed"));
        }
        let stream = match timeout(config.connect_timeout, TcpStream::connect(address)).await {
            Err(_) => return Err(TransportError::Timeout),
            Ok(Err(_)) => return Err(TransportError::Io("telnet_connect_failed")),
            Ok(Ok(stream)) => stream,
        };
        // Sem Nagle: linhas curtas de comando nao esperam o ACK anterior. Falhar aqui so custa latencia.
        let _ = stream.set_nodelay(true);
        Self::new(stream, policy, &address.to_string(), logger, config)
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin + Send> Transport for TelnetTransport<S> {
    async fn send_line(&mut self, line: &str) -> Result<(), TransportError> {
        self.check_open()?;
        // CR/LF/NUL dentro da linha seriam outro comando (Enter) para o equipamento; o modelo ja os
        // recusa e o transporte nao confia nisso. (`&str` nunca tem o byte 255: nada a duplicar.)
        if line.len() > MAX_LINE_BYTES {
            return Err(TransportError::Io("telnet_line_too_long"));
        }
        if line.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
            return Err(TransportError::Io("telnet_line_invalid"));
        }
        self.out.extend_from_slice(line.as_bytes());
        self.out.extend_from_slice(b"\r\n");
        self.flush().await
    }

    async fn send_key(&mut self, key: &str) -> Result<(), TransportError> {
        self.check_open()?;
        if key.len() > MAX_KEY_BYTES {
            return Err(TransportError::Io("telnet_line_too_long"));
        }
        self.out.extend_from_slice(key.as_bytes());
        self.flush().await
    }

    async fn read_chunk(
        &mut self,
        max_bytes: usize,
        wait: Duration,
    ) -> Result<Vec<u8>, TransportError> {
        let deadline = Instant::now() + wait;
        loop {
            self.check_open()?;
            if !self.ready.is_empty() {
                let count = self.ready.len().min(max_bytes.max(1));
                return Ok(self.ready.drain(..count).collect());
            }
            if self.eof {
                return Err(TransportError::Closed);
            }
            // Respostas de negociacao pendentes saem antes de esperar mais entrada.
            self.flush().await?;
            let mut buffer = [0_u8; READ_BUF];
            match timeout_at(deadline, self.stream.read(&mut buffer)).await {
                Err(_) => return Err(TransportError::Timeout),
                Ok(Err(_)) => return Err(self.fail(TransportError::Io("telnet_io"))),
                Ok(Ok(0)) => self.eof = true,
                Ok(Ok(count)) => self.accept(&buffer[..count])?,
            }
        }
    }

    async fn close(&mut self) {
        self.failed.get_or_insert(TransportError::Closed);
        let _ = timeout(self.write_timeout, self.stream.shutdown()).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn feed_all(input: &[u8]) -> (Result<(), IacError>, Vec<u8>, Vec<u8>) {
        let mut parser = IacParser::new();
        let (mut data, mut replies) = (Vec::new(), Vec::new());
        let result = parser.feed(input, &mut data, &mut replies);
        (result, data, replies)
    }

    #[test]
    fn plain_text_passes_and_iac_iac_is_the_literal_byte_255() {
        let (result, data, replies) = feed_all(b"login: \xff\xffok\r\n");
        assert_eq!(result, Ok(()));
        assert_eq!(data, b"login: \xffok\r\n");
        assert!(replies.is_empty());
    }

    #[test]
    fn cr_nul_is_a_single_cr_but_a_lone_nul_is_data() {
        let (_, data, _) = feed_all(b"a\r\0b\0c\r\nd");
        assert_eq!(data, b"a\rb\0c\r\nd");
    }

    #[test]
    fn echo_and_sga_are_accepted_once_everything_else_is_refused_once() {
        let mut input = Vec::new();
        for _ in 0..3 {
            input.extend_from_slice(&[IAC, WILL, OPT_ECHO, IAC, WILL, OPT_SGA, IAC, DO, OPT_SGA]);
            input.extend_from_slice(&[IAC, DO, 31, IAC, DO, 24, IAC, WILL, 200, IAC, DO, 0]);
            input.extend_from_slice(&[IAC, WILL, 31, IAC, WILL, 24, IAC, WILL, 0]);
        }
        let (result, data, replies) = feed_all(&input);
        assert_eq!(result, Ok(()));
        assert!(data.is_empty());
        assert_eq!(
            replies,
            [
                IAC, DO, OPT_ECHO, IAC, DO, OPT_SGA, IAC, WILL, OPT_SGA, // aceitas
                IAC, WONT, 31, IAC, WONT, 24, IAC, DONT, 200, IAC, WONT,
                0, // recusadas, uma vez
                IAC, DONT, 31, IAC, DONT, 24, IAC, DONT,
                0, // o equipamento oferecendo NAWS/TTYPE/binario
            ]
        );
    }

    #[test]
    fn wont_and_dont_answer_only_what_was_enabled() {
        let (_, _, replies) = feed_all(&[IAC, WONT, OPT_ECHO, IAC, DONT, OPT_SGA, IAC, WONT, 77]);
        assert!(replies.is_empty(), "nada estava ligado: nada a confirmar");
        let (_, _, replies) = feed_all(&[
            IAC, WILL, OPT_ECHO, IAC, WONT, OPT_ECHO, IAC, DO, OPT_SGA, IAC, DONT, OPT_SGA,
        ]);
        assert_eq!(
            replies,
            [
                IAC, DO, OPT_ECHO, IAC, DONT, OPT_ECHO, IAC, WILL, OPT_SGA, IAC, WONT, OPT_SGA
            ]
        );
    }

    #[test]
    fn single_byte_commands_are_ignored() {
        let (result, data, replies) = feed_all(&[b'a', IAC, NOP, b'b', IAC, GA, b'c']);
        assert_eq!(result, Ok(()));
        assert_eq!(data, b"abc");
        assert!(replies.is_empty());
    }

    #[test]
    fn subnegotiations_are_swallowed_even_with_an_escaped_iac_inside() {
        let (result, data, replies) = feed_all(&[b'a', IAC, SB, 24, 1, IAC, IAC, 7, IAC, SE, b'b']);
        assert_eq!(result, Ok(()));
        assert_eq!(data, b"ab");
        assert!(replies.is_empty());
    }

    #[test]
    fn a_subnegotiation_over_the_ceiling_is_an_error_at_exactly_one_byte_past() {
        let mut ok = vec![IAC, SB, 24];
        ok.extend(std::iter::repeat_n(b'x', MAX_SUBNEGOTIATION));
        ok.extend_from_slice(&[IAC, SE, b'z']);
        let (result, data, _) = feed_all(&ok);
        assert_eq!((result, data), (Ok(()), b"z".to_vec()));

        let mut bad = vec![IAC, SB, 24];
        bad.extend(std::iter::repeat_n(b'x', MAX_SUBNEGOTIATION + 1));
        bad.extend_from_slice(&[IAC, SE]);
        assert_eq!(feed_all(&bad).0, Err(IacError::SubnegotiationTooLong));
        // Sem terminador e sem fim: o teto tambem vale (nao acumula).
        let endless = vec![b'x'; MAX_SUBNEGOTIATION + 10];
        let mut input = vec![IAC, SB, 24];
        input.extend(endless);
        assert_eq!(feed_all(&input).0, Err(IacError::SubnegotiationTooLong));
    }

    #[test]
    fn malformed_sequences_are_errors_not_guesses() {
        for input in [
            vec![IAC, 0x10],             // comando que nao existe
            vec![IAC, SE],               // SE fora de subnegociacao
            vec![IAC, SB, 24, IAC, NOP], // IAC inesperado dentro da subnegociacao
            vec![IAC, 0],
        ] {
            assert_eq!(feed_all(&input).0, Err(IacError::Malformed), "{input:?}");
        }
    }

    #[test]
    fn a_negotiation_ping_pong_hits_the_reply_ceiling() {
        let mut input = Vec::new();
        for _ in 0..MAX_NEGOTIATION_REPLIES {
            input.extend_from_slice(&[IAC, WILL, OPT_ECHO, IAC, WONT, OPT_ECHO]);
        }
        assert_eq!(feed_all(&input).0, Err(IacError::NegotiationLimit));
    }

    #[test]
    fn a_flood_of_control_bytes_without_data_is_an_error_but_data_resets_the_run() {
        let flood = [IAC, NOP].repeat(MAX_CONTROL_RUN / 2 + 1);
        assert_eq!(feed_all(&flood).0, Err(IacError::ControlFlood));
        let mut spaced = Vec::new();
        for _ in 0..4 {
            spaced.extend([IAC, NOP].repeat(MAX_CONTROL_RUN / 2 - 1));
            spaced.push(b'x');
        }
        let (result, data, _) = feed_all(&spaced);
        assert_eq!(result, Ok(()));
        assert_eq!(data, b"xxxx");
    }

    /// Gerador proprio, semente fixa: sem dependencia.
    struct Xorshift(u64);

    impl Xorshift {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
    }

    #[test]
    fn deterministic_fuzz_never_panics_and_chunking_does_not_change_the_result() {
        let alphabet = [
            IAC, IAC, IAC, WILL, WONT, DO, DONT, SB, SE, NOP, GA, OPT_ECHO, OPT_SGA, 24, 31, 0,
            b'\r', b'\n', b'a', 0x7f, 0x80, 0xfe,
        ];
        let mut rng = Xorshift(0x9e37_79b9_7f4a_7c15);
        for round in 0..20_000_u32 {
            let length = (rng.next() % 96) as usize;
            let input: Vec<u8> = (0..length)
                .map(|_| {
                    let value = rng.next();
                    if value.is_multiple_of(4) {
                        (value >> 8) as u8
                    } else {
                        alphabet[(value >> 8) as usize % alphabet.len()]
                    }
                })
                .collect();
            let (whole, data, replies) = feed_all(&input);
            assert!(data.len() <= input.len(), "round {round}");
            assert!(replies.len() <= 3 * input.len() / 3 + 3, "round {round}");

            let mut parser = IacParser::new();
            let (mut chunked_data, mut chunked_replies) = (Vec::new(), Vec::new());
            let mut result = Ok(());
            let mut at = 0;
            while at < input.len() && result.is_ok() {
                let take = 1 + (rng.next() % 5) as usize;
                let end = (at + take).min(input.len());
                result = parser.feed(&input[at..end], &mut chunked_data, &mut chunked_replies);
                at = end;
            }
            assert_eq!(whole.is_ok(), result.is_ok(), "round {round}: {input:?}");
            if whole.is_ok() {
                assert_eq!(data, chunked_data, "round {round}: {input:?}");
                assert_eq!(replies, chunked_replies, "round {round}: {input:?}");
            }
        }
    }

    #[test]
    fn the_policy_needs_both_switches_and_defaults_to_off() {
        for (org, asset, allowed) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (true, true, true),
        ] {
            let policy = TransportPolicy {
                telnet_organization_enabled: org,
                telnet_asset_enabled: asset,
            };
            assert_eq!(policy.telnet_allowed(), allowed, "{org} {asset}");
        }
        assert!(!TransportPolicy::default().telnet_allowed());
        // Campo ausente = desligado; campo desconhecido e recusado (nada habilita por engano).
        let empty: TransportPolicy = serde_json::from_str("{}").unwrap();
        assert!(!empty.telnet_allowed());
        let one: TransportPolicy =
            serde_json::from_str(r#"{"telnet_organization_enabled":true}"#).unwrap();
        assert!(!one.telnet_allowed());
        assert!(serde_json::from_str::<TransportPolicy>(r#"{"telnet_allowed":true}"#).is_err());
    }
}
