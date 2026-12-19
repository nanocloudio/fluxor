//! The provisioning record and the references a module's params carry.

use fluxor_contracts::graph::env_bind::{KIND_STR, KIND_STR_CHUNKED, KIND_U16, KIND_U8};
use fluxor_contracts::params_tlv::{self, TLV_END, TLV_MAGIC, TLV_VERSION};
use fluxor_contracts::provision::{
    check, encode, encode_into, has_refs, pem_certs_to_der, placeholder_key, record_bound, resolve,
    resolved_bound, valid_key, Record, RecordError, Ref, Unresolved, CRC_LEN, FLAG_DEFAULT,
    HEAD_LEN, KIND_BLOB, KIND_ENUM, KIND_PEM_CERTS, KIND_U16_ARRAY, MAX_ARRAY, MAX_KEY, MAX_VALUE,
    REF_TAG,
};

fn record(entries: &[(&str, &str)]) -> Vec<u8> {
    let e: Vec<(&[u8], &[u8])> = entries
        .iter()
        .map(|(k, v)| (k.as_bytes(), v.as_bytes()))
        .collect();
    encode(&e).expect("encodes")
}

#[test]
fn a_record_round_trips() {
    let bytes = record(&[("wifi.ssid", "Workshop"), ("mqtt.server_name", "mqtt.t1")]);
    assert_eq!(&bytes[..4], b"FXPV");
    assert_eq!(bytes[4], 1);
    let r = Record::decode(&bytes).expect("decodes");
    assert_eq!(r.len(), 2);
    assert_eq!(r.get(b"wifi.ssid"), Some(&b"Workshop"[..]));
    assert_eq!(r.get(b"mqtt.server_name"), Some(&b"mqtt.t1"[..]));
    assert_eq!(r.get(b"absent"), None);
    let keys: Vec<&[u8]> = r.entries().map(|(k, _)| k).collect();
    assert_eq!(keys, vec![&b"wifi.ssid"[..], &b"mqtt.server_name"[..]]);
}

#[test]
fn an_empty_record_round_trips() {
    let bytes = record(&[]);
    assert_eq!(bytes.len(), HEAD_LEN + CRC_LEN);
    let r = Record::decode(&bytes).expect("decodes");
    assert!(r.is_empty());
}

#[test]
fn a_record_reads_from_an_erased_sector() {
    let mut sector = vec![0xFFu8; 4096];
    let bytes = record(&[("device.name", "sensor-1")]);
    sector[..bytes.len()].copy_from_slice(&bytes);
    let r = Record::decode(&sector).expect("decodes ahead of the erased tail");
    assert_eq!(r.get(b"device.name"), Some(&b"sensor-1"[..]));
    assert!(
        Record::decode(&[0xFF; 4096]).is_none(),
        "an erased sector holds none"
    );
}

#[test]
fn a_bad_crc_is_no_record() {
    let mut bytes = record(&[("wifi.psk", "secret")]);
    let n = bytes.len();
    bytes[HEAD_LEN + 3] ^= 0x01; // a body byte
    assert!(Record::decode(&bytes).is_none());
    bytes[HEAD_LEN + 3] ^= 0x01;
    bytes[n - 1] ^= 0x80; // the CRC itself
    assert!(Record::decode(&bytes).is_none());
}

#[test]
fn a_truncated_record_is_no_record() {
    let bytes = record(&[("wifi.ssid", "Workshop")]);
    for cut in 0..bytes.len() {
        assert!(Record::decode(&bytes[..cut]).is_none(), "cut at {cut}");
    }
}

#[test]
fn a_record_whose_count_disagrees_is_no_record() {
    let mut bytes = record(&[("a", "1"), ("b", "2")]);
    bytes[6] = 1; // count 1, body of two
    let n = bytes.len() - CRC_LEN;
    let crc = fluxor_contracts::checksum::crc32(&bytes[..n]);
    bytes[n..].copy_from_slice(&crc.to_le_bytes());
    assert!(Record::decode(&bytes).is_none());
}

#[test]
fn keys_are_lowercase_names_of_at_most_48() {
    assert!(valid_key(b"mqtt.ca"));
    assert!(valid_key(b"a-b_c.0"));
    assert!(valid_key(&[b'k'; MAX_KEY]));
    assert!(!valid_key(&[b'k'; MAX_KEY + 1]));
    assert!(!valid_key(b""));
    assert!(!valid_key(b"Wifi.ssid"));
    assert!(!valid_key(b"wifi ssid"));
    assert!(!valid_key(b"wifi/ssid"));
}

#[test]
fn the_encoder_refuses_what_the_decoder_would() {
    let long = "k".repeat(MAX_KEY + 1);
    assert_eq!(encode(&[(long.as_bytes(), b"v")]), Err(RecordError::BadKey));
    assert_eq!(
        encode(&[(&b"a"[..], &b"1"[..]), (&b"a"[..], &b"2"[..])]),
        Err(RecordError::BadKey),
        "a key named twice"
    );
    let big = vec![b'x'; MAX_VALUE + 1];
    assert_eq!(
        encode(&[(&b"a"[..], &big[..])]),
        Err(RecordError::BadValue),
        "past what an entry's length states"
    );
    // A record is as long as its values: no fixed ceiling.
    let long = vec![b'x'; 9000];
    let bytes = encode(&[(&b"a"[..], &long[..])]).expect("past a 4 KiB sector");
    assert_eq!(bytes.len(), HEAD_LEN + 1 + 1 + 2 + 9000 + CRC_LEN);
    assert!(Record::decode(&bytes).is_some());
    assert!(
        Record::decode(&bytes[..4096]).is_none(),
        "a reader's window bounds it"
    );
    let mut small = [0u8; 16];
    assert_eq!(
        encode_into(&[(&b"a"[..], &b"0123456789"[..])], &mut small),
        Err(RecordError::TooBig)
    );
}

#[test]
fn a_placeholder_names_its_key() {
    assert_eq!(placeholder_key("${provision:mqtt.ca}"), Some("mqtt.ca"));
    assert_eq!(placeholder_key("${file:mqtt.ca}"), None);
    assert_eq!(placeholder_key("x${provision:mqtt.ca}"), None);
    assert_eq!(placeholder_key("${provision:mqtt.ca"), None);
}

// ── References ──────────────────────────────────────────────────────────

fn reference(target: u8, kind: u8, min: u32, max: u32, key: &str, label: &str) -> Vec<u8> {
    Ref {
        target,
        kind,
        has_default: false,
        min,
        max,
        key: key.as_bytes(),
        label: label.as_bytes(),
        choices: &[],
    }
    .encode()
    .expect("a reference")
}

/// A v1 params blob: `basic` entries, the terminator, then `extended` bytes.
fn params(basic: &[(u8, Vec<u8>)], extended: &[u8]) -> Vec<u8> {
    let mut p = vec![TLV_MAGIC, TLV_VERSION, 0, 0];
    for (tag, v) in basic {
        p.push(*tag);
        p.push(v.len() as u8);
        p.extend_from_slice(v);
    }
    p.extend_from_slice(&[TLV_END, 0]);
    let n = (p.len() - 4) as u16;
    p[2..4].copy_from_slice(&n.to_le_bytes());
    p.extend_from_slice(extended);
    p
}

fn basic(blob: &[u8]) -> Vec<(u8, Vec<u8>)> {
    params_tlv::entries(blob)
        .map(|(t, v)| (t, v.to_vec()))
        .collect()
}

fn resolved<'p>(p: &'p [u8], rec: Option<&Record<'_>>) -> Result<Vec<u8>, Unresolved<'p>> {
    let mut out = vec![0u8; resolved_bound(p, rec)];
    let n = resolve(p, rec, &mut out)?;
    out.truncate(n);
    Ok(out)
}

#[test]
fn a_reference_round_trips_and_cuts_its_label() {
    let v = reference(
        5,
        KIND_STR,
        0,
        63,
        "mqtt.server_name",
        "tls_mqtt.verify_hostname",
    );
    let r = Ref::decode(&v).expect("decodes");
    assert_eq!(r.target, 5);
    assert_eq!(r.key, b"mqtt.server_name");
    assert_eq!(r.label, b"tls_mqtt.verify_hostname");
    let long = "m".repeat(400);
    let v = reference(5, KIND_STR, 0, 63, "k", &long);
    assert_eq!(v.len(), 255, "one basic entry");
    assert!(Ref::decode(&v).is_some());
    let mut bad = reference(5, 99, 0, 1, "k", "m.p");
    assert!(Ref::decode(&bad).is_none(), "an unknown kind");
    bad = reference(5, KIND_STR, 0, 1, "k", "m.p");
    bad[0] = REF_TAG;
    assert!(Ref::decode(&bad).is_none(), "a reserved target");
}

#[test]
fn references_resolve_to_their_params_entries() {
    let rec = record(&[("wifi.ssid", "Workshop"), ("port", "8883"), ("mode", "0x2")]);
    let rec = Record::decode(&rec).unwrap();
    let p = params(
        &[
            (1, vec![7]),
            (
                REF_TAG,
                reference(2, KIND_STR, 0, 32, "wifi.ssid", "wifi.ssid"),
            ),
            (
                REF_TAG,
                reference(3, KIND_U16, 1, 65535, "port", "mqtt.port"),
            ),
            (REF_TAG, reference(4, KIND_U8, 0, 3, "mode", "tls.mode")),
        ],
        &[10, 0, 0, 2, 0xAA, 0xBB],
    );
    assert!(has_refs(&p));
    let out = resolved(&p, Some(&rec)).expect("resolves");
    assert_eq!(
        basic(&out),
        vec![
            (1, vec![7]),
            (2, b"Workshop".to_vec()),
            (3, 8883u16.to_le_bytes().to_vec()),
            (4, vec![2]),
        ]
    );
    assert!(!has_refs(&out));
    // The terminator and the extended section after it are kept whole, and
    // the header's advisory length runs through the terminator.
    assert_eq!(&out[out.len() - 6..], &[10, 0, 0, 2, 0xAA, 0xBB]);
    let term = params_tlv::terminator_at(&out, out.len()).unwrap();
    assert_eq!(
        usize::from(u16::from_le_bytes([out[2], out[3]])),
        term + 2 - 4
    );
}

#[test]
fn a_long_value_is_chunked_for_a_chunked_param_and_refused_for_a_plain_one() {
    let long = "t".repeat(600);
    let rec = record(&[("enroll.token", &long)]);
    let rec = Record::decode(&rec).unwrap();
    let chunked = params(
        &[(
            REF_TAG,
            reference(9, KIND_STR_CHUNKED, 0, 4096, "enroll.token", "dev.token"),
        )],
        &[],
    );
    let out = resolved(&chunked, Some(&rec)).expect("resolves");
    let parts = basic(&out);
    assert_eq!(parts.len(), 3);
    assert!(parts.iter().all(|(t, _)| *t == 9));
    let joined: Vec<u8> = parts.into_iter().flat_map(|(_, v)| v).collect();
    assert_eq!(joined, long.as_bytes());

    let plain = params(
        &[(
            REF_TAG,
            reference(9, KIND_STR, 0, 4096, "enroll.token", "dev.token"),
        )],
        &[],
    );
    assert_eq!(
        resolved(&plain, Some(&rec)),
        Err(Unresolved::Malformed {
            key: b"enroll.token",
            label: b"dev.token"
        })
    );
}

#[test]
fn a_missing_key_or_record_names_the_key_and_the_param() {
    let p = params(
        &[(
            REF_TAG,
            reference(2, KIND_STR, 0, 32, "wifi.psk", "wifi.password"),
        )],
        &[],
    );
    let want = Err(Unresolved::Missing {
        key: &b"wifi.psk"[..],
        label: &b"wifi.password"[..],
    });
    assert_eq!(resolved(&p, None), want);
    let rec = record(&[("wifi.ssid", "x")]);
    assert_eq!(resolved(&p, Record::decode(&rec).as_ref()), want);
}

#[test]
fn a_value_outside_its_param_is_malformed() {
    let rec = record(&[("n", "300"), ("s", "toolong"), ("x", "nope")]);
    let rec = Record::decode(&rec).unwrap();
    for (kind, max, key) in [
        (KIND_U8, 255, "n"),  // past a u8
        (KIND_U16, 200, "n"), // past its bound
        (KIND_STR, 3, "s"),   // longer than its bound
        (KIND_U16, 9, "x"),   // not a number
    ] {
        let p = params(&[(REF_TAG, reference(2, kind, 0, max, key, "m.p"))], &[]);
        assert!(
            matches!(resolved(&p, Some(&rec)), Err(Unresolved::Malformed { .. })),
            "kind {kind} max {max} key {key}"
        );
    }
}

#[test]
fn an_empty_string_writes_no_entry() {
    let rec = record(&[("wifi.psk", "")]);
    let rec = Record::decode(&rec).unwrap();
    let p = params(
        &[(
            REF_TAG,
            reference(2, KIND_STR, 0, 63, "wifi.psk", "wifi.password"),
        )],
        &[],
    );
    let out = resolved(&p, Some(&rec)).expect("resolves");
    assert!(basic(&out).is_empty());
}

fn b64(bytes: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in bytes.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                s.push(A[(n >> (18 - 6 * i)) as usize & 63] as char);
            } else {
                s.push('=');
            }
        }
    }
    s
}

fn pem(der: &[u8]) -> String {
    let body = b64(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}

#[test]
fn pem_certificates_decode_to_concatenated_der() {
    let a: Vec<u8> = (0..=255u8).cycle().take(700).collect();
    let b = vec![0x30, 0x03, 1, 2, 3];
    let text = format!("subject=CN x\n{}{}", pem(&a), pem(&b));
    let mut out = vec![0u8; 1024];
    let n = pem_certs_to_der(text.as_bytes(), &mut out).expect("decodes");
    assert_eq!(&out[..n], [a.clone(), b].concat().as_slice());
    assert_eq!(pem_certs_to_der(b"no certificate", &mut out), None);
    assert_eq!(
        pem_certs_to_der(b"-----BEGIN CERTIFICATE-----\nAAAA\n", &mut out),
        None,
        "an unclosed block"
    );
    assert_eq!(
        pem_certs_to_der(
            b"-----BEGIN CERTIFICATE-----\nA!AA\n-----END CERTIFICATE-----",
            &mut out
        ),
        None,
        "not base64"
    );
}

#[test]
fn an_800_byte_pem_ca_resolves_to_an_extended_entry_after_the_terminator() {
    // A P-256 CA certificate is some 550 bytes of DER, 800 of PEM.
    let der: Vec<u8> = std::iter::once(0x30)
        .chain((0..560u32).map(|i| i as u8))
        .collect();
    let ca = pem(&der);
    assert!(ca.len() >= 750, "{} bytes of PEM", ca.len());
    let rec = record(&[("mqtt.ca", &ca), ("mqtt.server_name", "mqtt.t1")]);
    let rec = Record::decode(&rec).unwrap();
    let p = params(
        &[
            (1, vec![0]),
            (
                REF_TAG,
                reference(12, KIND_PEM_CERTS, 1, 16 * 1024, "mqtt.ca", "tls.trust"),
            ),
            (
                REF_TAG,
                reference(
                    24,
                    KIND_STR,
                    0,
                    64,
                    "mqtt.server_name",
                    "tls.verify_hostname",
                ),
            ),
        ],
        &[17, 0, 0, 1, 1],
    );
    let out = resolved(&p, Some(&rec)).expect("resolves");
    assert_eq!(basic(&out), vec![(1, vec![0]), (24, b"mqtt.t1".to_vec())]);
    let term = params_tlv::terminator_at(&out, out.len()).unwrap();
    let ext = &out[term + 2..];
    // What the params carried after the terminator, then the anchors.
    assert_eq!(&ext[..5], &[17, 0, 0, 1, 1]);
    assert_eq!(ext[5], 12);
    assert_eq!(ext[6], 0);
    assert_eq!(usize::from(u16::from_be_bytes([ext[7], ext[8]])), der.len());
    assert_eq!(&ext[9..], der.as_slice());
    assert!(out.len() <= resolved_bound(&p, Some(&rec)));
}

#[test]
fn one_record_serves_params_in_any_module_order() {
    // Two graphs place the same modules at different indexes; the record
    // names keys, so each module's params resolve the same wherever it sits.
    let rec = record(&[("wifi.ssid", "Workshop"), ("mqtt.server_name", "mqtt.t1")]);
    let rec = Record::decode(&rec).unwrap();
    let wifi = params(
        &[(
            REF_TAG,
            reference(1, KIND_STR, 0, 32, "wifi.ssid", "wifi.ssid"),
        )],
        &[],
    );
    let tls = params(
        &[(
            REF_TAG,
            reference(
                24,
                KIND_STR,
                0,
                64,
                "mqtt.server_name",
                "tls.verify_hostname",
            ),
        )],
        &[],
    );
    let graph_a = [&wifi, &tls];
    let graph_b = [&tls, &wifi];
    let a: Vec<Vec<u8>> = graph_a
        .iter()
        .map(|p| resolved(p, Some(&rec)).unwrap())
        .collect();
    let b: Vec<Vec<u8>> = graph_b
        .iter()
        .map(|p| resolved(p, Some(&rec)).unwrap())
        .collect();
    assert_eq!(a[0], b[1]);
    assert_eq!(a[1], b[0]);
    assert_eq!(basic(&a[0]), vec![(1, b"Workshop".to_vec())]);
}

#[test]
fn params_without_references_are_copied() {
    let p = params(&[(1, vec![2])], &[3]);
    assert!(!has_refs(&p));
    assert_eq!(resolved(&p, None).unwrap(), p);
}

#[test]
fn a_reference_that_breaks_its_layout_is_refused() {
    let p = params(&[(REF_TAG, vec![1, 2, 3])], &[]);
    assert_eq!(resolved(&p, None), Err(Unresolved::BadReference));
    let mut out = [0u8; 4];
    let ok = params(&[(REF_TAG, reference(1, KIND_STR, 0, 8, "k", "m.p"))], &[]);
    let rec = record(&[("k", "v")]);
    assert_eq!(
        resolve(&ok, Record::decode(&rec).as_ref(), &mut out),
        Err(Unresolved::TooBig)
    );
}

// ── Bytes, defaults, lists and blobs ────────────────────────────────────

#[test]
fn a_value_is_bytes() {
    let e: [(&[u8], &[u8]); 1] = [(b"cal", &[0xFF, 0x00, 0xFE])];
    let bytes = encode(&e).expect("a value need not be text");
    assert_eq!(
        Record::decode(&bytes).unwrap().get(b"cal"),
        Some(&[0xFF, 0x00, 0xFE][..])
    );
}

fn with_default(target: u8, kind: u8, max: u32, key: &str) -> Vec<u8> {
    Ref {
        target,
        kind,
        has_default: true,
        min: 0,
        max,
        key: key.as_bytes(),
        label: b"m.p",
        choices: &[],
    }
    .encode()
    .expect("a reference")
}

#[test]
fn a_default_stands_until_the_record_names_its_key() {
    let p = params(
        &[
            (REF_TAG, with_default(4, KIND_U16, 65535, "mqtt.port")),
            (4, 1883u16.to_le_bytes().to_vec()),
            (5, vec![7]),
        ],
        &[],
    );
    let r = Ref::decode(&p[6..6 + p[5] as usize]).expect("decodes");
    assert!(r.has_default);
    assert_eq!(r.kind, KIND_U16, "the flag is not part of the kind");
    assert_eq!(p[7] & FLAG_DEFAULT, FLAG_DEFAULT, "packed in the kind byte");
    let none = resolved(&p, None).expect("no record: the default");
    assert_eq!(
        basic(&none),
        vec![(4, 1883u16.to_le_bytes().to_vec()), (5, vec![7])]
    );
    let rec = record(&[("mqtt.port", "8883")]);
    let out = resolved(&p, Record::decode(&rec).as_ref()).expect("the record's value");
    assert_eq!(
        basic(&out),
        vec![(4, 8883u16.to_le_bytes().to_vec()), (5, vec![7])],
        "the default is replaced, not doubled"
    );
}

#[test]
fn certificates_have_no_default() {
    let r = Ref {
        target: 12,
        kind: KIND_PEM_CERTS,
        has_default: true,
        min: 1,
        max: 4096,
        key: b"mqtt.ca",
        label: b"t.trust",
        choices: &[],
    };
    assert!(r.encode().is_none());
    let mut v = reference(12, KIND_PEM_CERTS, 1, 4096, "mqtt.ca", "t.trust");
    v[1] |= FLAG_DEFAULT;
    assert!(Ref::decode(&v).is_none());
}

#[test]
fn a_list_is_one_entry_of_u16() {
    let p = params(
        &[(
            REF_TAG,
            reference(3, KIND_U16_ARRAY, 0, 1000, "cal.points", "m.p"),
        )],
        &[],
    );
    let rec = record(&[("cal.points", "1, 2 0x10,999")]);
    let out = resolved(&p, Record::decode(&rec).as_ref()).expect("resolves");
    let want: Vec<u8> = [1u16, 2, 16, 999]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    assert_eq!(basic(&out), vec![(3, want)]);
    for bad in ["1,1001", "1,x", "70000"] {
        let rec = record(&[("cal.points", bad)]);
        assert!(
            matches!(
                resolved(&p, Record::decode(&rec).as_ref()),
                Err(Unresolved::Malformed { .. })
            ),
            "{bad}"
        );
    }
    let many = vec!["1"; MAX_ARRAY + 1].join(",");
    let rec = record(&[("cal.points", &many)]);
    assert!(matches!(
        resolved(&p, Record::decode(&rec).as_ref()),
        Err(Unresolved::Malformed { .. })
    ));
}

#[test]
fn a_blob_is_packed_as_the_builder_packs_one() {
    let p = params(
        &[(
            REF_TAG,
            reference(6, KIND_BLOB, 0, 2000, "cal.table", "m.p"),
        )],
        &[],
    );
    let value: Vec<u8> = (0..600u32).map(|i| (i % 251) as u8).collect();
    let e: [(&[u8], &[u8]); 1] = [(b"cal.table", &value)];
    let rec = encode(&e).unwrap();
    let out = resolved(&p, Record::decode(&rec).as_ref()).expect("resolves");
    let entries = basic(&out);
    assert_eq!(entries.len(), 3, "253 + 255 + 92");
    assert!(entries.iter().all(|(t, _)| *t == 6));
    assert_eq!(
        &entries[0].1[..2],
        &600u16.to_le_bytes(),
        "its length first"
    );
    let mut joined = entries[0].1[2..].to_vec();
    joined.extend_from_slice(&entries[1].1);
    joined.extend_from_slice(&entries[2].1);
    assert_eq!(joined, value);
    let small = params(
        &[(REF_TAG, reference(6, KIND_BLOB, 0, 100, "cal.table", "m.p"))],
        &[],
    );
    assert!(matches!(
        resolved(&small, Record::decode(&rec).as_ref()),
        Err(Unresolved::Malformed { .. })
    ));
}

#[test]
fn check_reaches_resolves_verdict_without_writing() {
    let rec = record(&[("n", "300"), ("s", "ok")]);
    let rec = Record::decode(&rec).unwrap();
    let r = |kind, max, key: &'static str, has_default| Ref {
        target: 2,
        kind,
        has_default,
        min: 0,
        max,
        key: key.as_bytes(),
        label: b"m.p",
        choices: &[],
    };
    assert_eq!(check(&r(KIND_STR, 8, "s", false), Some(&rec)), Ok(()));
    assert!(matches!(
        check(&r(KIND_U8, 255, "n", false), Some(&rec)),
        Err(Unresolved::Malformed { .. })
    ));
    assert!(matches!(
        check(&r(KIND_STR, 8, "absent", false), Some(&rec)),
        Err(Unresolved::Missing { .. })
    ));
    assert!(matches!(
        check(&r(KIND_STR, 8, "absent", false), None),
        Err(Unresolved::Missing { .. })
    ));
    assert_eq!(
        check(&r(KIND_STR, 8, "absent", true), Some(&rec)),
        Ok(()),
        "a default answers an absent key"
    );
    let pem = "-----BEGIN CERTIFICATE-----\nMAMCAQE=\n-----END CERTIFICATE-----\n";
    let ca = record(&[("ca", pem)]);
    let ca = Record::decode(&ca).unwrap();
    assert_eq!(
        check(&r(KIND_PEM_CERTS, 64, "ca", false), Some(&ca)),
        Ok(())
    );
    assert!(matches!(
        check(&r(KIND_PEM_CERTS, 2, "ca", false), Some(&ca)),
        Err(Unresolved::Malformed { .. })
    ));
}

#[test]
fn the_record_bound_is_derived_from_the_keys_and_their_types() {
    assert_eq!(record_bound(&[]), 0, "no reference, no record");
    let r = |kind, max, key: &'static str| Ref {
        target: 1,
        kind,
        has_default: false,
        min: 0,
        max,
        key: key.as_bytes(),
        label: b"m.p",
        choices: &[],
    };
    let refs = [
        r(KIND_U16, 65535, "port"),
        r(KIND_STR, 32, "ssid"),
        r(KIND_STR, 63, "ssid"),
        r(KIND_BLOB, 300, "cal"),
    ];
    // One entry per key at its longest value: an integer's text, the
    // longer of the two strings, the blob's max.
    let want = HEAD_LEN + CRC_LEN + (1 + 4 + 2 + 10) + (1 + 4 + 2 + 63) + (1 + 3 + 2 + 300);
    assert_eq!(record_bound(&refs), want);
    // A record of the longest values fits it.
    let ssid = "s".repeat(63);
    let cal = vec![0u8; 300];
    let e: [(&[u8], &[u8]); 3] = [
        (b"port", b"0x0000ffff"),
        (b"ssid", ssid.as_bytes()),
        (b"cal", &cal),
    ];
    assert_eq!(encode(&e).unwrap().len(), want);
    // A plain string is one entry, whatever its max says.
    assert_eq!(r(KIND_STR, 5000, "s").value_bound(), 255);
}

// ── Enums ───────────────────────────────────────────────────────────────

/// A choice table: `[value][name_len][name]` per name.
fn choices(names: &[(u8, &str)]) -> Vec<u8> {
    let mut t = Vec::new();
    for (v, n) in names {
        t.push(*v);
        t.push(n.len() as u8);
        t.extend_from_slice(n.as_bytes());
    }
    t
}

fn enum_ref(
    target: u8,
    has_default: bool,
    key: &str,
    label: &str,
    table: &[u8],
) -> Option<Vec<u8>> {
    Ref {
        target,
        kind: KIND_ENUM,
        has_default,
        min: 0,
        max: 0,
        key: key.as_bytes(),
        label: label.as_bytes(),
        choices: table,
    }
    .encode()
}

/// An enum's reference carries the names the graph allows it, so the
/// kernel turns a record's name into its value with no table of its own;
/// a label is cut before a choice is.
#[test]
fn an_enum_reference_carries_its_choices() {
    let table = choices(&[(1, "none"), (0, "hardware")]);
    let v = enum_ref(3, false, "nanocloud.vault-seal", "vault.seal", &table).expect("encodes");
    let r = Ref::decode(&v).expect("decodes");
    assert_eq!(r.kind, KIND_ENUM);
    assert_eq!(r.label, b"vault.seal");
    assert_eq!(r.choices, &table[..]);
    assert_eq!(r.choice(b"hardware"), Some(0));
    assert_eq!(r.choice(b"none"), Some(1));
    assert_eq!(r.choice(b"owner"), None, "a name the graph did not allow");
    assert_eq!(r.choice(b"0"), None, "a number is not a name");
    let names: Vec<&[u8]> = r.choice_names().collect();
    assert_eq!(
        names,
        vec![&b"none"[..], &b"hardware"[..]],
        "in the graph's order"
    );
    assert_eq!(r.value_bound(), 8, "its longest name");

    let long = "m".repeat(400);
    let v = enum_ref(3, false, "k", &long, &table).expect("the label is cut");
    assert_eq!(v.len(), 255, "one basic entry");
    let r = Ref::decode(&v).expect("decodes");
    assert_eq!(r.choices, &table[..], "every choice kept");

    // Tables that break their layout, and choices on another kind.
    for bad in [
        Vec::new(),
        choices(&[(0, "")]),
        choices(&[(0, "none"), (1, "none")]),
        vec![0, 9, b'n'],
    ] {
        assert!(enum_ref(3, false, "k", "m.p", &bad).is_none(), "{bad:?}");
    }
    let r = Ref {
        target: 3,
        kind: KIND_U8,
        has_default: false,
        min: 0,
        max: 2,
        key: b"k",
        label: b"m.p",
        choices: &table,
    };
    assert!(r.encode().is_none(), "choices belong to an enum");
    let key = "k".repeat(48);
    let wide: Vec<(u8, String)> = (0..8)
        .map(|i| (i, format!("{i}{}", "n".repeat(30))))
        .collect();
    let wide: Vec<(u8, &str)> = wide.iter().map(|(v, n)| (*v, n.as_str())).collect();
    assert!(
        enum_ref(3, false, &key, "m.p", &choices(&wide)).is_none(),
        "a key and choices past one entry"
    );

    // A decoded entry whose table is cut short is no reference.
    let v = enum_ref(3, false, "k", "m.p", &table).unwrap();
    assert!(Ref::decode(&v[..v.len() - 1]).is_none());
    assert!(Ref::decode(&v[..12 + 1 + 3]).is_none(), "no table at all");
}

/// A record names an enum's value; the node writes the value it stands for,
/// and refuses a name the reference does not list, or a number, as a value
/// out of range is refused.
#[test]
fn an_enum_resolves_from_its_name() {
    let table = choices(&[(1, "none"), (0, "hardware")]);
    let p = params(
        &[
            (
                REF_TAG,
                enum_ref(3, false, "vault.seal", "vault.seal", &table).unwrap(),
            ),
            (5, vec![7]),
        ],
        &[],
    );
    for (name, value) in [("hardware", 0u8), ("none", 1)] {
        let rec = record(&[("vault.seal", name)]);
        let rec = Record::decode(&rec);
        let out = resolved(&p, rec.as_ref()).expect(name);
        assert_eq!(basic(&out), vec![(3, vec![value]), (5, vec![7])], "{name}");
        let r = Ref::decode(&p[6..6 + p[5] as usize]).unwrap();
        assert_eq!(check(&r, rec.as_ref()), Ok(()), "{name}");
    }
    for bad in ["owner", "0", "Hardware", "hardware ", ""] {
        let rec = record(&[("vault.seal", bad)]);
        let rec = Record::decode(&rec);
        assert_eq!(
            resolved(&p, rec.as_ref()),
            Err(Unresolved::Malformed {
                key: b"vault.seal",
                label: b"vault.seal"
            }),
            "{bad:?}"
        );
        let r = Ref::decode(&p[6..6 + p[5] as usize]).unwrap();
        assert!(check(&r, rec.as_ref()).is_err(), "{bad:?}");
    }
    let empty = record(&[]);
    assert_eq!(
        resolved(&p, Record::decode(&empty).as_ref()),
        Err(Unresolved::Missing {
            key: b"vault.seal",
            label: b"vault.seal"
        }),
        "a required enum with no value"
    );

    // With a default, the record's name replaces it.
    let p = params(
        &[
            (
                REF_TAG,
                enum_ref(3, true, "vault.seal", "vault.seal", &table).unwrap(),
            ),
            (3, vec![1]),
        ],
        &[],
    );
    assert_eq!(basic(&resolved(&p, None).unwrap()), vec![(3, vec![1])]);
    let rec = record(&[("vault.seal", "hardware")]);
    let out = resolved(&p, Record::decode(&rec).as_ref()).unwrap();
    assert_eq!(basic(&out), vec![(3, vec![0])], "replaced, not doubled");

    let r = Ref::decode(&p[6..6 + p[5] as usize]).unwrap();
    assert_eq!(record_bound(&[r]), HEAD_LEN + CRC_LEN + 1 + 10 + 2 + 8);
}
