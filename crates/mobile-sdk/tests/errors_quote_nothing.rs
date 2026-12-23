// Copyright (c) 2026 Pingolin LLC
//
// This file is part of Pingolin Mobile SDK.
//
// Pingolin Mobile SDK is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// Pingolin Mobile SDK is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License

//! What the SDK opens and then cannot read is never quoted: not in the error it
//! returns, nor in that error's Debug form, nor in a log line. Each content here
//! decrypts and then doesn't parse, or is a stored or imported file that doesn't.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use pingolin_mobile::*;
use std::sync::{Arc, Mutex};

const CIRCLE: &str = "5f1e8a52-6d0b-4c1e-9a44-3b7f2c9d1e10";
const USER: &str = "0c9d7a31-2f4e-4b58-8d16-7e5a9b3c2f01";

/// Contents that decrypt and don't parse as what they should be. Every one holds
/// some of `PRIVATE`.
const BROKEN: [&[u8]; 6] = [
    // Text where a number belongs.
    br#"{"latitude":"52.516274","longitude":13.377704,"timestamp":1787458765476}"#,
    // A number out of its range.
    br#"{"latitude":52.516274,"longitude":13.377704,"timestamp":1787458765476,"battery_level":987654}"#,
    // A text instead of the whole.
    br#""Rosenweg 14""#,
    // Broken JSON.
    br#"{"latitude":52.516274,"longitude":13.377704 Rosenweg 14"#,
    // Cut short.
    br#"{"latitude":52.516274,"longitude":13.377"#,
    // Not UTF-8.
    b"{\"latitude\":52.516274,\"longitude\":13.377704,\"name\":\"Rosenweg \xff\xfe\"}",
];

/// Parts of the contents above, and the bytes of two of them as a list prints them.
const PRIVATE: [&str; 8] =
    ["52.516", "13.377", "987654", "Rosenweg", "1787458765476", "Monday at home", "53, 50, 46", "82, 111, 115"];

fn assert_private(how: &str, text: &str) {
    for part in PRIVATE {
        assert!(!text.contains(part), "{how} quotes {part:?}: {text}");
    }
}

/// The error of `result`, with nothing private in either of its forms.
fn refused<T>(how: &str, result: Result<T, MobileError>) -> String {
    let Err(e) = result else { panic!("{how}: read") };
    let (shown, debug) = (e.to_string(), format!("{e:?}"));
    assert_private(how, &shown);
    assert_private(how, &debug);
    shown
}

#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Everything logged during `run`, at every level.
fn logged(run: impl FnOnce()) -> String {
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::with_default(subscriber, run);
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    assert_private("a log line", &text);
    text
}

#[derive(Clone, Default)]
struct Store(Arc<Mutex<Option<StoredKeyData>>>);

impl KeyStorageCallback for Store {
    fn store_keys(&self, data: StoredKeyData) -> Result<(), StorageCallbackError> {
        *self.0.lock().unwrap() = Some(data);
        Ok(())
    }
    fn load_keys(&self) -> Result<Option<StoredKeyData>, StorageCallbackError> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn delete_keys(&self) -> Result<(), StorageCallbackError> {
        *self.0.lock().unwrap() = None;
        Ok(())
    }
}

/// A device that made `CIRCLE`, what it stored, and the circle's key.
fn device() -> (Arc<CryptoManager>, StoredKeyData, Vec<u8>) {
    let store = Store::default();
    let crypto = CryptoManager::new();
    crypto.register_secure_storage(Box::new(store.clone()));
    crypto.load_persisted_keys().unwrap();
    crypto.generate_keypair();
    let made = crypto.prepare_circle_creation().unwrap();
    crypto.finalize_circle_creation(made.temp_circle_id, CIRCLE.to_string()).unwrap();
    let stored = store.0.lock().unwrap().clone().expect("stored");
    let keys: serde_json::Value = serde_json::from_str(&stored.circle_keys_json).unwrap();
    let key = B64.decode(keys[CIRCLE]["1"].as_str().expect("the circle's key")).unwrap();
    (crypto, stored, key)
}

fn seal(key: &[u8], plaintext: &[u8]) -> EncryptedData {
    let nonce = [7u8; 24];
    let sealed = XChaCha20Poly1305::new_from_slice(key).unwrap().encrypt(XNonce::from_slice(&nonce), plaintext).unwrap();
    EncryptedData { nonce: hex::encode(nonce), ciphertext: hex::encode(sealed) }
}

#[test]
#[allow(deprecated)] // the readers by pseudonym stay exported
fn a_position_that_does_not_read_is_not_quoted() {
    let (crypto, _, key) = device();
    let circle = || CIRCLE.to_string();
    let msg_key = [9u8; 32];
    let wrap = seal(&key, &msg_key);
    logged(|| {
        for content in BROKEN {
            let row = seal(&key, content);
            refused("decrypt_location", crypto.decrypt_location(circle(), row.clone()));
            refused("decrypt_location_bound", crypto.decrypt_location_bound(circle(), row.clone(), "pseudonym".into()));
            refused(
                "decrypt_location_bound_for_user",
                crypto.decrypt_location_bound_for_user(circle(), row.clone(), USER.into()),
            );
            refused(
                "decrypt_location_with_session_key_bound",
                crypto.decrypt_location_with_session_key_bound(circle(), row.clone(), "c:1".into(), "pseudonym".into()),
            );
            refused(
                "decrypt_location_with_session_key_bound_for_user",
                crypto.decrypt_location_with_session_key_bound_for_user(circle(), row, "c:1".into(), USER.into()),
            );
            let payload = seal(&msg_key, content);
            let envelope = || (circle(), wrap.ciphertext.clone(), wrap.nonce.clone(), payload.ciphertext.clone(), payload.nonce.clone());
            let (c, w, wn, p, pn) = envelope();
            refused("unwrap_and_decrypt_location", crypto.unwrap_and_decrypt_location(c, w, wn, p, pn));
            let (c, w, wn, p, pn) = envelope();
            refused("unwrap_and_decrypt_location_v2", crypto.unwrap_and_decrypt_location_v2(c, w, wn, p, pn));
            let (c, w, wn, p, pn) = envelope();
            refused(
                "unwrap_and_decrypt_location_bound",
                crypto.unwrap_and_decrypt_location_bound(c, w, wn, p, pn, "pseudonym".into()),
            );
            let (c, w, wn, p, pn) = envelope();
            refused(
                "unwrap_and_decrypt_location_bound_for_user",
                crypto.unwrap_and_decrypt_location_bound_for_user(c, w, wn, p, pn, USER.into()),
            );
        }
    });
    // The error still says what is wrong, and where.
    let said = refused("decrypt_location", crypto.decrypt_location(circle(), seal(&key, BROKEN[0])));
    assert_eq!(said, "Serialization error: JSON of another shape at line 1, column 23");
}

#[test]
fn a_place_that_does_not_read_is_not_quoted_in_the_log() {
    let (crypto, _, key) = device();
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    let monitor = BoundaryMonitor::new(crypto);
    let place = |name: &[u8], location: &[u8]| EncryptedPlace {
        id: "a-place".into(),
        circle_id: Some(CIRCLE.into()),
        encrypted_name: seal(&key, name),
        encrypted_location: seal(&key, location),
        radius_meters: 100,
    };
    let log = logged(|| {
        let mut places: Vec<EncryptedPlace> = BROKEN.iter().map(|content| place(b"Home", content)).collect();
        // A name that is not text.
        places.push(place(BROKEN[5], br#"{"latitude":1.0,"longitude":2.0,"timestamp":3}"#));
        assert_eq!(runtime.block_on(monitor.load_encrypted_places(places)).unwrap(), 0);
    });
    assert_eq!(log.matches(" WARN ").count(), BROKEN.len() + 1, "each one is logged: {log}");
    assert!(!log.contains("a-place"), "a line names no place: {log}");
}

#[test]
fn names_times_and_conditions_that_do_not_read_are_not_quoted() {
    let (crypto, _, key) = device();
    let circle = || CIRCLE.to_string();
    logged(|| {
        let text = seal(&key, BROKEN[5]);
        refused("decrypt_data", crypto.decrypt_data(circle(), text.clone()));
        refused("decrypt_data_v2", crypto.decrypt_data_v2(circle(), text.clone(), "name".into()));
        refused("decrypt_data_by_key_id", crypto.decrypt_data_by_key_id(circle(), text, "c:1".into()));
        refused("decrypt_timestamp", crypto.decrypt_timestamp(circle(), seal(&key, b"1787458765476 Rosenweg")));
        for content in BROKEN.iter().copied().chain([&br#"{"active_days":"Monday at home"}"#[..]]) {
            // A position's fields are all unknown to the conditions, which skip them.
            if crypto.decrypt_alert_conditions(circle(), seal(&key, content)).is_ok() {
                continue;
            }
            refused("decrypt_alert_conditions", crypto.decrypt_alert_conditions(circle(), seal(&key, content)));
        }
        refused(
            "decrypt_alert_conditions",
            crypto.decrypt_alert_conditions(circle(), seal(&key, br#"{"active_days":"Monday at home"}"#)),
        );
    });
}

#[test]
fn stored_keys_and_pins_that_do_not_read_are_not_quoted() {
    let (_, stored, _) = device();
    let with = |change: &dyn Fn(&mut StoredKeyData)| {
        let mut data = stored.clone();
        change(&mut data);
        data
    };
    let broken = [
        with(&|d| d.pinned_keys_json = Some(r#"{"a":"Rosenweg 14"}"#.into())),
        with(&|d| d.pinned_keys_json = Some(r#"{"a":{"first_pinned_at":"Rosenweg 14"}}"#.into())),
        with(&|d| d.circle_keys_json = r#"{"a":"Rosenweg 14"}"#.into()),
        with(&|d| d.circle_keys_json = r#"{"a":{"1":987654}}"#.into()),
        with(&|d| d.circle_keys_json = r#"{"a":{"1":"Rosenweg 14"#.into()),
    ];
    for data in broken {
        // At the load.
        let log = logged(|| {
            let crypto = CryptoManager::new();
            crypto.register_secure_storage(Box::new(Store(Arc::new(Mutex::new(Some(data.clone()))))));
            refused("load_persisted_keys", crypto.load_persisted_keys());
        });
        assert!(log.contains("could not be decoded"), "{log}");
        // And before the first write of a device that never loaded.
        let log = logged(|| {
            let crypto = CryptoManager::new();
            crypto.register_secure_storage(Box::new(Store(Arc::new(Mutex::new(Some(data.clone()))))));
            crypto.import_private_key(data.private_key.clone()).unwrap();
        });
        assert!(log.contains("doesn't decode"), "{log}");
    }
    // An identity key that is not base64: not one of its characters either.
    let data = with(&|d| d.private_key = format!("!{}", &d.private_key[1..]));
    let log = logged(|| {
        let crypto = CryptoManager::new();
        crypto.register_secure_storage(Box::new(Store(Arc::new(Mutex::new(Some(data))))));
        crypto.generate_keypair();
    });
    assert!(log.contains("doesn't decode"), "{log}");
    assert!(!log.contains("symbol") && !log.contains("byte 33"), "{log}");
}

#[test]
fn an_import_that_does_not_read_is_not_quoted() {
    let (crypto, _, _) = device();
    logged(|| {
        let empty = crypto.export_member_pins(USER.into()).unwrap();
        for exported in [
            r#""Rosenweg 14""#.to_string(),
            r#"{"format":987654}"#.to_string(),
            r#"{"format":"Rosenweg 14"#.to_string(),
            empty.replacen("\"format\":\"", "\"format\":\"Rosenweg 14 ", 1),
            empty.replacen("\"pins\":{}", "\"pins\":\"Rosenweg 14\"", 1),
        ] {
            assert_ne!(exported, empty);
            refused("import_member_pins", crypto.import_member_pins(USER.into(), exported));
        }
    });
}

struct Kept(&'static str);

impl BackgroundMonitorPlatform for Kept {
    fn show_local_notification(&self, _: String, _: String, _: String) {}
    fn request_server_notification(&self, _: String, _: String, _: String) {}
    fn fetch_latest_locations(&self, _: Vec<String>) {}
    fn persist_state(&self, _: String) {}
    fn load_persisted_state(&self) -> Option<String> {
        Some(self.0.to_string())
    }
}

#[test]
fn a_kept_monitoring_state_that_does_not_read_is_not_quoted() {
    let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
    for state in [
        r#"{"monitored_users":"Rosenweg 14"}"#,
        r#"{"monitored_users":{},"last_processed":{"a":"Rosenweg 14"},"queued_locations":[]}"#,
        r#"Rosenweg 14"#,
    ] {
        let service = BackgroundMonitorService::new(BoundaryMonitor::new(CryptoManager::new()));
        logged(|| {
            runtime.block_on(service.set_platform(Box::new(Kept(state))));
            refused("restore_state", runtime.block_on(service.restore_state()));
        });
    }
}

#[test]
fn a_malformed_id_or_hex_is_not_quoted() {
    let (crypto, mut stored, _) = device();
    crypto.generate_signing_keypair();
    let key = "ab".repeat(32);
    // The same device with its key held as version 2, so a link down from it is read.
    stored.circle_keys_json = stored.circle_keys_json.replacen("\"1\":", "\"2\":", 1);
    let later = CryptoManager::new();
    later.register_secure_storage(Box::new(Store(Arc::new(Mutex::new(Some(stored))))));
    later.load_persisted_keys().unwrap();
    logged(|| {
        let said = refused(
            "compute_safety_number",
            crypto.compute_safety_number("Rosenweg 14".into(), USER.into(), key.clone(), key.clone()),
        );
        assert!(said.contains("not a UUID"), "{said}");
        for (link, nonce) in [("Rosenweg 14", "00"), ("00", "Rosenweg 14")] {
            let said = refused("import_key_chain_link", later.import_key_chain_link(CIRCLE.into(), 2, 1, link.into(), nonce.into()));
            assert!(said.contains("not hex") && !said.contains("'R'"), "{said}");
        }
    });
}
