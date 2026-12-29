//! Cross-language checks against regulog's Python proof records.
//!
//! `tests/fixtures/regulog/python-written/` holds records written by regulog's own
//! `write_proof` (see `generate.py` next to them). `rust-written/` holds records
//! written by this crate; `generate.py` checks them with regulog's `verify_record`.
//!
//! - Regenerate the Rust-written fixtures: `MPL_REGEN_FIXTURES=1 cargo test -p mpl-protocol --test regulog_compat`
//! - Check fresh Rust records with Python as part of the tests: set
//!   `REGULOG_CORE_SRC` to regulog's `packages/regulog-core/src` (needs `python3`).

use std::path::{Path, PathBuf};
use std::process::Command;

use mpl_core::proof_record::{
    canonical_json, evaluated_at_now, interaction_record, new_proof_id, parse_json,
    python_float_repr, record_file_text, verify_record, verify_record_file, verify_record_text,
    write_proof, CanonValue, ContractResult, InteractionInputs, InteractionVerdict, RecordStatus,
    PROOF_ID_PREFIX, RECORD_HASH_FIELD,
};
use serde_json::{json, Value};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/regulog")
}

fn json_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "json"))
        .collect();
    files.sort();
    files
}

fn without_hash(record: &CanonValue) -> CanonValue {
    match record {
        CanonValue::Object(entries) => CanonValue::Object(
            entries
                .iter()
                .filter(|(k, _)| k != RECORD_HASH_FIELD)
                .cloned()
                .collect(),
        ),
        other => other.clone(),
    }
}

#[test]
fn python_written_records_verify_byte_for_byte() {
    let expected: Value =
        serde_json::from_str(&std::fs::read_to_string(fixtures().join("expected.json")).unwrap())
            .unwrap();
    let files = json_files(&fixtures().join("python-written"));
    assert_eq!(files.len(), expected.as_object().unwrap().len());
    for path in files {
        let name = path.file_name().unwrap().to_str().unwrap();
        let want = &expected[name];
        let text = std::fs::read_to_string(&path).unwrap();
        let record = parse_json(&text).unwrap();
        assert_eq!(
            canonical_json(&without_hash(&record)),
            want["canonical"].as_str().unwrap(),
            "{name}: canonical JSON differs from Python"
        );
        let check = verify_record(&record).unwrap();
        assert_eq!(
            check.computed_record_sha256,
            want["record_sha256"].as_str().unwrap(),
            "{name}"
        );
        assert_eq!(
            check.status.as_str(),
            want["status"].as_str().unwrap(),
            "{name}"
        );
    }
}

#[test]
fn float_formatting_matches_python_repr() {
    let corpus: Vec<(String, String)> =
        serde_json::from_str(&std::fs::read_to_string(fixtures().join("floats.json")).unwrap())
            .unwrap();
    assert!(corpus.len() > 2000);
    for (bits, want) in corpus {
        let x = f64::from_bits(u64::from_str_radix(&bits, 16).unwrap());
        assert_eq!(python_float_repr(x), want, "bits {bits}");
        // And parsing Python's text gives the same double back.
        assert_eq!(parse_json(&want).unwrap(), CanonValue::Float(x), "{want}");
    }
}

/// Change every ASCII letter or digit in each valid fixture, one at a time. Each
/// edit either breaks the JSON or, if it changes the record, makes it tampered.
#[test]
fn one_byte_edits_are_detected() {
    let mut detected = 0;
    for path in json_files(&fixtures().join("python-written")) {
        let text = std::fs::read_to_string(&path).unwrap();
        let original = parse_json(&text).unwrap();
        if verify_record(&original).unwrap().status != RecordStatus::Valid {
            continue;
        }
        let original_canon = canonical_json(&original);
        let bytes = text.as_bytes();
        for i in 0..bytes.len() {
            let replacement = match bytes[i] {
                b'0'..=b'8' | b'a'..=b'y' | b'A'..=b'Y' => bytes[i] + 1,
                b'9' => b'0',
                b'z' => b'a',
                b'Z' => b'A',
                _ => continue,
            };
            let mut edited = bytes.to_vec();
            edited[i] = replacement;
            let edited = String::from_utf8(edited).unwrap();
            let Ok(record) = parse_json(&edited) else {
                continue;
            };
            if canonical_json(&record) == original_canon {
                continue; // same value, e.g. a float digit beyond double precision
            }
            let check = verify_record(&record).unwrap();
            assert_ne!(
                check.status,
                RecordStatus::Valid,
                "{}: edit at byte {i} not detected",
                path.display()
            );
            detected += 1;
        }
    }
    assert!(detected > 1000, "only {detected} edits checked");
}

fn rust_written_records() -> Vec<CanonValue> {
    let mut records = Vec::new();
    // An mpl.interaction record, as the proxy writes one.
    records.push(
        interaction_record(
            "MPL-fixture-interaction",
            "2026-12-29T12:00:00.000000+00:00",
            &InteractionInputs {
                protocol: "mcp".into(),
                method: "tools/call".into(),
                tool: "place_order".into(),
                server: "broker-mcp:8080".into(),
                actor: Some("agent:trader-ü".into()),
                request_id: Some(json!(7)),
                arguments: json!({"symbol": "VOD.L", "qty": 100, "limit": 0.0725, "note": "日本\n\"q\""}),
                redacted_arguments: None,
            },
            &InteractionVerdict {
                contract: ContractResult {
                    checked: true,
                    stype: Some("org.finance.Order.v1".into()),
                    valid: true,
                    schema_valid: true,
                    qom_passed: true,
                    profile: Some("qom-basic".into()),
                    errors: vec![],
                },
                qom_scores: vec![("sf".into(), 1.0), ("ic".into(), 0.9512)],
                forwarded: true,
                upstream_status: Some(200),
                response_sha256: Some("f".repeat(64)),
                closegate: None,
                regulus: None,
            },
            &"0".repeat(64),
        )
        .unwrap(),
    );
    // Each valid Python fixture, rewritten by Rust: floats, escapes and non-ASCII
    // text go through the Rust writer and must still verify in Python.
    for path in json_files(&fixtures().join("python-written")) {
        let mut record =
            without_hash(&parse_json(&std::fs::read_to_string(&path).unwrap()).unwrap());
        if verify_record(&parse_json(&std::fs::read_to_string(&path).unwrap()).unwrap())
            .unwrap()
            .status
            != RecordStatus::Valid
        {
            continue;
        }
        let id = record
            .get("proof_id")
            .unwrap()
            .as_str()
            .unwrap()
            .replace("REGULOG-", "MPL-rewritten-");
        record.insert("proof_id", CanonValue::Str(id));
        records.push(record);
    }
    records
}

#[test]
fn rust_written_fixtures_are_current() {
    let dir = fixtures().join("rust-written");
    let regen = std::env::var_os("MPL_REGEN_FIXTURES").is_some();
    let mut expected_names = Vec::new();
    for mut record in rust_written_records() {
        let tmp = std::env::temp_dir().join(format!("mpl-rw-{}", uuid_like()));
        let path = write_proof(&mut record, &tmp).unwrap();
        let name = path.file_name().unwrap().to_owned();
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_dir_all(&tmp).unwrap();
        assert_eq!(text, record_file_text(&record));
        assert_eq!(
            verify_record_text(&text).unwrap().status,
            RecordStatus::Valid
        );
        if regen {
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(&name), &text).unwrap();
        } else {
            let committed = std::fs::read_to_string(dir.join(&name)).unwrap_or_default();
            assert_eq!(
                committed, text,
                "{name:?} is out of date: rerun with MPL_REGEN_FIXTURES=1, then generate.py"
            );
        }
        expected_names.push(name);
    }
    assert_eq!(json_files(&dir).len(), expected_names.len());
    for path in json_files(&dir) {
        assert_eq!(
            verify_record_file(&path).unwrap().status,
            RecordStatus::Valid
        );
    }
}

fn uuid_like() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

/// Records written by Rust right now verify with regulog's Python `verify_record`.
/// Runs when `REGULOG_CORE_SRC` points at regulog's `packages/regulog-core/src`.
#[test]
fn python_verifies_fresh_rust_records() {
    let Some(src) = std::env::var_os("REGULOG_CORE_SRC") else {
        eprintln!("skipped: set REGULOG_CORE_SRC to run regulog's verify_record on Rust records");
        return;
    };
    let dir = std::env::temp_dir().join(format!("mpl-fresh-{}", uuid_like()));
    for mut record in rust_written_records() {
        record.insert("proof_id", CanonValue::Str(new_proof_id(PROOF_ID_PREFIX)));
        record.insert("evaluated_at", CanonValue::Str(evaluated_at_now()));
        write_proof(&mut record, &dir).unwrap();
    }
    let out = Command::new("python3")
        .args(["-I", "-B"])
        .arg(fixtures().join("generate.py"))
        .arg("--regulog-src")
        .arg(&src)
        .arg("--verify")
        .arg(&dir)
        .output()
        .expect("python3 must be on PATH when REGULOG_CORE_SRC is set");
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(
        out.status.success(),
        "regulog rejected Rust records:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
