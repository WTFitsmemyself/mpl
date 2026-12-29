//! `mpl verify-record`: check a regulog proof record against its `record_sha256`.
//!
//! Same outcomes and exit codes as `regulog verify-record`: exit 0 for `valid`
//! and for `no_hash` (a record written before regulog added the hash, which
//! cannot be checked for edits), exit 1 for `tampered`, exit 2 if the file cannot
//! be read or is not a JSON object.

use std::path::Path;

use colored::Colorize;
use serde_json::{json, Value};

use mpl_core::proof_record::{canonical_json, verify_record_file, CanonValue, ProofRecordError};

pub const EXIT_VALID: i32 = 0;
pub const EXIT_TAMPERED: i32 = 1;
pub const EXIT_INVALID_INPUT: i32 = 2;

fn to_json(v: &Option<CanonValue>) -> Value {
    v.as_ref()
        .and_then(|v| serde_json::from_str(&canonical_json(v)).ok())
        .unwrap_or(Value::Null)
}

fn label(v: &Option<CanonValue>) -> String {
    match v {
        Some(CanonValue::Str(s)) => s.clone(),
        Some(other) => canonical_json(other),
        None => "None".to_string(),
    }
}

/// Check `path`, print the result, and return the exit code.
pub fn run(path: &Path, json_output: bool) -> i32 {
    let check = match verify_record_file(path) {
        Ok(check) => check,
        Err(e) => {
            let msg = match e {
                ProofRecordError::NotObject => "a proof record must be a JSON object".to_string(),
                other => format!("cannot read record: {other}"),
            };
            eprintln!("{}: {msg}", "error".red());
            return EXIT_INVALID_INPUT;
        }
    };
    let status = check.status.as_str();
    if json_output {
        let payload = json!({
            "status": status,
            "intact": check.status.intact(),
            "proof_id": to_json(&check.proof_id),
            "stored_record_sha256": to_json(&check.stored_record_sha256),
            "computed_record_sha256": check.computed_record_sha256,
        });
        println!(
            "{}",
            serde_json::to_string_pretty(&payload).unwrap_or_default()
        );
    } else {
        let id = label(&check.proof_id);
        match check.status {
            mpl_core::proof_record::RecordStatus::Valid => {
                println!("{}: {id} matches its record_sha256", "valid".green())
            }
            mpl_core::proof_record::RecordStatus::Tampered => println!(
                "{}: {id} does not match its record_sha256 (stored {}, computed {})",
                "tampered".red(),
                label(&check.stored_record_sha256),
                check.computed_record_sha256
            ),
            mpl_core::proof_record::RecordStatus::NoHash => println!(
                "{}: {id} has no record_sha256 (written before regulog added one); it cannot be checked for edits",
                "no hash".yellow()
            ),
        }
    }
    if check.status == mpl_core::proof_record::RecordStatus::Tampered {
        EXIT_TAMPERED
    } else {
        EXIT_VALID
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../mpl-protocol/tests/fixtures/regulog/python-written")
            .join(name)
    }

    #[test]
    fn exit_codes_match_regulog() {
        assert_eq!(
            run(&fixture("REGULOG-fixture-unicode.json"), false),
            EXIT_VALID
        );
        assert_eq!(
            run(&fixture("REGULOG-fixture-nohash.json"), true),
            EXIT_VALID
        );
        assert_eq!(
            run(&fixture("REGULOG-fixture-tampered.json"), false),
            EXIT_TAMPERED
        );
        assert_eq!(
            run(&fixture("REGULOG-fixture-badtype.json"), true),
            EXIT_TAMPERED
        );
        assert_eq!(
            run(&fixture("does-not-exist.json"), false),
            EXIT_INVALID_INPUT
        );

        let dir = std::env::temp_dir().join(format!("mplx-vr-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let list = dir.join("list.json");
        std::fs::write(&list, "[1, 2]").unwrap();
        assert_eq!(run(&list, false), EXIT_INVALID_INPUT);
        let broken = dir.join("broken.json");
        std::fs::write(&broken, "{\"proof_id\": ").unwrap();
        assert_eq!(run(&broken, false), EXIT_INVALID_INPUT);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
