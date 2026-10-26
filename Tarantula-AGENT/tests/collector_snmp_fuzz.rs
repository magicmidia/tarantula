//! Fuzz deterministico (semente fixa, gerador proprio, sem crate nova) do decodificador BER/SNMP
//! e casos hostis dirigidos. Propriedades: nunca entra em panico, nunca fica em laco, respeita os
//! tetos (varbinds, engine ID, arcos de OID, profundidade) e recusa o que o parser estrito proibe.

use tarantula_agent::collector::snmp::{
    ber::{self, BerError, MAX_DEPTH, MAX_OID_ARCS, Oid, Reader},
    pdu::{
        self, MAX_ENGINE_ID, MAX_VARBINDS, MsgData, Pdu, PduKind, ScopedPdu, UsmParams, V3Header,
        Value, VarBind,
    },
};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

fn oid(text: &str) -> Oid {
    Oid::parse(text).unwrap()
}

fn sample_pdu() -> Pdu {
    Pdu {
        kind: PduKind::Response,
        request_id: 4242,
        second: 0,
        third: 0,
        varbinds: vec![
            VarBind {
                oid: oid("1.3.6.1.2.1.1.1.0"),
                value: Value::OctetString(b"descricao".to_vec()),
            },
            VarBind {
                oid: oid("1.3.6.1.2.1.1.2.0"),
                value: Value::Oid(oid("1.3.6.1.4.1.9.1.2290")),
            },
            VarBind {
                oid: oid("1.3.6.1.2.1.1.3.0"),
                value: Value::TimeTicks(4_000_000_000),
            },
            VarBind {
                oid: oid("1.3.6.1.2.1.2.2.1.5.1"),
                value: Value::Gauge32(u32::MAX),
            },
            VarBind {
                oid: oid("1.3.6.1.2.1.31.1.1.1.6.1"),
                value: Value::Counter64(u64::MAX),
            },
            VarBind {
                oid: oid("1.3.6.1.2.1.4.20.1.1.1"),
                value: Value::IpAddress([10, 0, 0, 1]),
            },
            VarBind {
                oid: oid("1.3.6.1.2.1.2.2.1.9.1"),
                value: Value::Integer(-5),
            },
            VarBind {
                oid: oid("1.3.6.1.2.1.1.9.0"),
                value: Value::EndOfMibView,
            },
        ],
    }
}

fn seeds() -> Vec<Vec<u8>> {
    let usm = UsmParams {
        engine_id: vec![0x80, 0, 0, 9, 3, 1, 2, 3],
        boots: 3,
        time: 99,
        user: b"tester".to_vec(),
        auth: vec![0xAA; 12],
        privacy: vec![7; 8],
    };
    let header = V3Header {
        msg_id: 77,
        max_size: 65_000,
        flags: 3,
    };
    let scoped = ScopedPdu {
        context_engine_id: vec![1, 2, 3],
        context_name: Vec::new(),
        pdu: sample_pdu(),
    };
    vec![
        pdu::encode_v2c(b"public-teste", &sample_pdu()),
        pdu::encode_v3(&header, &usm, &scoped.encode()).0,
        pdu::encode_v3(&header, &usm, &ber::encode_octets(&scoped.encode())).0,
    ]
}

fn decode_everything(input: &[u8]) {
    if let Ok((community, decoded)) = pdu::decode_v2c(input) {
        assert!(community.len() <= input.len() && decoded.varbinds.len() <= MAX_VARBINDS);
    }
    if let Ok(message) = pdu::decode_v3(input) {
        assert!(message.usm.engine_id.len() <= MAX_ENGINE_ID);
        assert!(message.auth_range.end <= input.len());
        if let MsgData::Plain(scoped) = &message.data {
            assert!(scoped.pdu.varbinds.len() <= MAX_VARBINDS);
        }
    }
    let _ = ScopedPdu::decode(input);
    let _ = Oid::from_ber(input);
    if let Ok(mut reader) = Reader::new(input) {
        let _ = reader.read();
        let _ = Reader::new(input).and_then(|mut r| r.integer());
    }
}

#[test]
fn seeds_round_trip() {
    let seeds = seeds();
    let (community, decoded) = pdu::decode_v2c(&seeds[0]).unwrap();
    assert_eq!(
        (community.as_slice(), &decoded),
        (&b"public-teste"[..], &sample_pdu())
    );
    for seed in &seeds[1..] {
        let message = pdu::decode_v3(seed).unwrap();
        assert_eq!(&seed[message.auth_range.clone()], &[0xAA; 12]);
    }
}

#[test]
fn mutated_messages_never_panic() {
    let mut rng = Rng(0x534E_4D50_5633_5438);
    let seeds = seeds();
    for round in 0..60_000 {
        let mut data = seeds[round % seeds.len()].clone();
        for _ in 0..=rng.below(4) {
            match rng.below(6) {
                0 if !data.is_empty() => {
                    let at = rng.below(data.len());
                    data[at] ^= 1 << rng.below(8);
                }
                1 if !data.is_empty() => {
                    let at = rng.below(data.len());
                    data[at] = rng.next() as u8;
                }
                2 => data.truncate(rng.below(data.len() + 1)),
                3 => {
                    let at = rng.below(data.len() + 1);
                    data.insert(at, [0x80, 0xFF, 0x84, 0x30, 0x06, 0x00][rng.below(6)]);
                }
                4 if data.len() > 2 => {
                    let at = rng.below(data.len() - 1);
                    data.remove(at);
                }
                _ if !data.is_empty() => {
                    let from = rng.below(data.len());
                    let chunk = data[from..data.len().min(from + 1 + rng.below(16))].to_vec();
                    let at = rng.below(data.len() + 1);
                    data.splice(at..at, chunk);
                }
                _ => {}
            }
        }
        decode_everything(&data);
    }
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = Rng(0xFEED_FACE_CAFE_BEEF);
    for _ in 0..40_000 {
        let length = rng.below(300);
        let mut data: Vec<u8> = (0..length).map(|_| rng.next() as u8).collect();
        // com tag de sequencia e comprimento coerente o decodificador chega mais fundo
        if length > 2 && rng.below(2) == 0 {
            data[0] = 0x30;
            data[1] = (length - 2).min(0x7F) as u8;
        }
        decode_everything(&data);
    }
}

#[test]
fn hostile_inputs_are_refused_with_typed_errors() {
    // aninhamento muito alem de MAX_DEPTH
    let mut nested = ber::tlv(0x05, &[]);
    for _ in 0..2000 {
        nested = ber::tlv(0x30, &nested);
    }
    assert!(nested.len() <= ber::MAX_TLV_LEN);
    assert!(pdu::decode_v2c(&nested).is_err() && pdu::decode_v3(&nested).is_err());
    let mut level = 0;
    let mut current = Reader::new(&nested).unwrap();
    while let Ok(range) = current.expect(0x30) {
        match current.enter(range) {
            Ok(inner) => {
                current = inner;
                level += 1;
            }
            Err(error) => {
                assert_eq!(error, BerError::TooDeep);
                break;
            }
        }
    }
    assert_eq!(level, MAX_DEPTH);

    // comprimento enorme e comprimento maior que o buffer: erro, nunca alocacao
    for bad in [
        &[0x30u8, 0x84, 0xFF, 0xFF, 0xFF, 0xFF][..],
        &[0x30, 0x84, 0x00, 0x01, 0x00, 0x00, 1],
        &[0x04, 0x82, 0xEA, 0x60, 1, 2, 3],
        &[0x30, 0x85, 1, 0, 0, 0, 0],
        &[0x30, 0x80, 0x00, 0x00],
    ] {
        assert!(Reader::new(bad).unwrap().read().is_err(), "{bad:02x?}");
    }

    // mais de MAX_VARBINDS varbinds
    let one = ber::tlv(
        0x30,
        &[ber::encode_oid(&oid("1.3.6.1")), ber::tlv(0x05, &[])].concat(),
    );
    let list = ber::tlv(0x30, &one.repeat(MAX_VARBINDS + 1));
    let body = [
        ber::encode_i64(1),
        ber::encode_i64(0),
        ber::encode_i64(0),
        list,
    ]
    .concat();
    let datagram = ber::tlv(
        0x30,
        &[
            ber::encode_i64(1),
            ber::encode_octets(b"c"),
            ber::tlv(0xA2, &body),
        ]
        .concat(),
    );
    assert_eq!(pdu::decode_v2c(&datagram).unwrap_err(), BerError::TooLong);

    // OID acima de MAX_OID_ARCS arcos e com sub-identificador acima de u32
    let mut arcs = vec![1, 3];
    arcs.extend(std::iter::repeat_n(1u32, MAX_OID_ARCS - 1));
    assert!(Oid::from_arcs(arcs).is_err());
    assert!(Oid::parse("1.3.6.1.4294967296").is_err());
    assert!(Oid::parse("3.1").is_err() && Oid::parse("1.40").is_err() && Oid::parse("1").is_err());

    // inteiros: 9 octetos com sinal e Gauge negativo
    assert!(ber::decode_i64(&[1; 9]).is_err());
    assert!(ber::decode_u32(&[0xFF, 0xFF]).is_err());
    assert!(ber::decode_u32(&[0x01, 0, 0, 0, 0]).is_err());
    assert_eq!(
        ber::decode_u32(&[0, 0xFF, 0xFF, 0xFF, 0xFF]).unwrap(),
        u32::MAX
    );

    // lixo depois da mensagem e PDU de tipo nao suportado (SET = 0xA3, Trap v2 = 0xA7)
    let mut trailing = pdu::encode_v2c(b"c", &sample_pdu());
    trailing.push(0);
    assert!(pdu::decode_v2c(&trailing).is_err());
    for tag in [0xA3u8, 0xA7, 0xA4, 0xA6] {
        let mut set = pdu::encode_v2c(b"c", &sample_pdu());
        let position = set.iter().position(|b| *b == 0xA2).unwrap();
        set[position] = tag;
        assert_eq!(
            pdu::decode_v2c(&set).unwrap_err(),
            BerError::UnexpectedTag,
            "{tag:#x}"
        );
    }
}
