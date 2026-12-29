"""Generate the regulog cross-language fixtures with regulog's own Python code.

The records in ``python-written/`` are written by regulog's ``write_proof``; the
Rust verifier in ``crates/mpl-protocol/src/proof_record.rs`` must accept them and
reproduce ``expected.json`` (status, ``record_sha256`` and the exact canonical
JSON). ``floats.json`` pins Python's float formatting for a corpus of doubles.
The records in ``rust-written/`` are written by the Rust code; this script checks
them with regulog's ``verify_record``.

Needs only the standard library and a regulog checkout:

    python3 -I -B generate.py --regulog-src PATH/TO/regulog/packages/regulog-core/src

Options:
    --check        regenerate into a temporary folder and fail if anything differs
                   from the committed fixtures (also verifies rust-written/)
    --verify DIR   only verify every *.json in DIR with regulog's verify_record;
                   exit 1 unless all are valid (used by the Rust test suite)
"""

from __future__ import annotations

import argparse
import filecmp
import json
import os
import random
import struct
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
EVALUATED_AT = "2026-12-29T12:00:00.000000+00:00"


def load_provenance(src: str):
    src_path = Path(src).resolve()
    if not (src_path / "regulog_core" / "provenance.py").is_file():
        sys.exit(f"error: {src_path} does not contain regulog_core/provenance.py")
    sys.path.insert(0, str(src_path))
    from regulog_core import provenance  # noqa: E402

    return provenance


def cases():
    """(name, inputs, verdict, rule_pack_digests) for each fixture record."""
    yield (
        "unicode",
        {
            "city": "Zürich",
            "jp": "日本語のテキスト",
            "emoji": "😀 and 🇬🇧",
            "combining": "e\u0301 vs \u00e9",
            "rtl": "مرحبا",
            "line_sep": "a\u2028b\u2029c",
            "del_and_bom": "x\u007fy\ufeffz",
            "keys": {"é": 1, "e": 2, "\uffff": 3, "𝔸": 4, "Z": 5, "a": 6, "10": 7, "9": 8},
        },
        {"status": "COMPLIANT", "note": "Überprüfung bestanden"},
        {"UK": "a" * 64, "ÉU": "b" * 64},
    )
    yield (
        "nested",
        {
            "empty_list": [],
            "empty_obj": {},
            "list_of_empties": [[], {}, [[]], [{}]],
            "deep": {"a": {"b": {"c": {"d": [1, [2, [3, {"e": None}]]]}}}},
            "bools": [True, False, None],
            "mixed": [{"z": 1, "a": [{"y": [], "b": {}}]}],
        },
        {"regimes": {"UK": {"violations": [], "citations": [{"source": "COBS 4.12A", "steps": []}]}}},
        {},
    )
    yield (
        "escapes",
        {
            "quote": 'say "hi"',
            "backslash": "C:\\path\\to",
            "slash": "a/b</script>",
            "controls": "\n\r\t\b\f",
            "nul_and_unit_sep": "\x00\x01\x1f",
            "key\nwith\tescapes\"": "value\\",
        },
        {"message": "line1\nline2", "tab\tkey": "\x07"},
        {"pack": "c" * 64},
    )
    yield (
        "numbers",
        {
            "ints": [0, -1, 1, 2**53, 2**63, 2**64 + 1, -(2**70), 10**40],
            "floats": [
                0.0, -0.0, 0.1, 1.5, 100.0, 3.14159, 1e-07, 2.5e-05, 0.0001,
                1e15, 1e16, 1e22, 1.2345e16, 5e-324, 1.7976931348623157e308,
                0.30000000000000004, 123456789.123, -2.5e-300,
            ],
        },
        {"score": 0.95, "threshold": 0.9, "count": 3},
        {"pack": "d" * 64},
    )
    yield (
        "nonfinite",
        {"values": [float("nan"), float("inf"), float("-inf")]},
        {"ok": False},
        {},
    )
    yield (
        "realistic",
        {
            "promotion": {"id": "PROMO-001", "channel": "social", "text": "Invest in £BTC now — 10% bonus!"},
            "client": {"id": "C-42", "categorisation": "restricted", "jurisdiction": "UK"},
            "investment": {"amount_gbp": 2500.5, "asset": "BTC"},
        },
        {
            "compliant": False,
            "violations": [
                {"rule": "risk_warning_missing", "citation": "COBS 4.12A.36R", "severity": "high"},
                {"rule": "incentive_prohibited", "citation": "COBS 4.12A.18R", "severity": "high"},
            ],
            "derivation": [["violation", ["PROMO-001", "risk_warning_missing"]]],
        },
        {"UK": "e" * 64},
    )


def write_python_fixtures(prov, out: Path) -> None:
    pw = out / "python-written"
    pw.mkdir(parents=True, exist_ok=True)
    expected = {}

    for name, inputs, verdict, digests in cases():
        rec = prov.make_proof_record(
            inputs=inputs, verdict=verdict, rule_pack_digests=digests,
            proof_id=f"REGULOG-fixture-{name}",
        )
        rec["evaluated_at"] = EVALUATED_AT
        prov.write_proof(rec, pw)

    # A record changed by one byte after it was written.
    # The file keeps the unicode record's proof_id: only the one byte differs.
    src = (pw / "REGULOG-fixture-unicode.json").read_text()
    text = src.replace("Z\\u00fcrich", "Z\\u00fcrick", 1)
    assert len(text) == len(src) and text != src
    (pw / "REGULOG-fixture-tampered.json").write_text(text)

    # A record written before regulog added record_sha256.
    old = prov.make_proof_record(
        inputs={"legacy": True}, verdict={"status": "COMPLIANT"}, rule_pack_digests={},
        proof_id="REGULOG-fixture-nohash",
    )
    old["evaluated_at"] = EVALUATED_AT
    (pw / "REGULOG-fixture-nohash.json").write_text(json.dumps(old, indent=2))

    # A record whose hash field is not a string.
    badtype = json.loads((pw / "REGULOG-fixture-nested.json").read_text())
    badtype[prov.RECORD_HASH_FIELD] = 12345
    (pw / "REGULOG-fixture-badtype.json").write_text(json.dumps(badtype, indent=2))

    status = {True: "valid", False: "tampered", None: "no_hash"}
    for path in sorted(pw.glob("*.json")):
        rec = json.loads(path.read_text(encoding="utf-8"))
        body = {k: v for k, v in rec.items() if k != prov.RECORD_HASH_FIELD}
        expected[path.name] = {
            "status": status[prov.verify_record(rec)],
            "record_sha256": prov.record_sha256(rec),
            "canonical": prov.canonical_json(body),
        }
    (out / "expected.json").write_text(json.dumps(expected, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def float_corpus():
    rng = random.Random(32)
    values = [
        0.0, -0.0, 1.0, 0.1, 0.2, 0.3, 1 / 3, 2 / 3, 1e-4, 1e-5, 9.999e-5, 0.00012345,
        1e15, 1e16, 9999999999999998.0, 1e17, 2.0**53, 2.0**53 + 2, 2.0**63, 2.0**64,
        5e-324, 2.2250738585072014e-308, 1.7976931348623157e308, 123.456, 0.95, 0.9,
    ]
    values += [10.0**e for e in range(-30, 31)]
    values += [rng.randint(1, 10**9) / 10 ** rng.randint(0, 12) for _ in range(500)]
    while len(values) < 2500:
        (x,) = struct.unpack(">d", rng.getrandbits(64).to_bytes(8, "big"))
        if x == x and x not in (float("inf"), float("-inf")):
            values.append(x)
    return [[struct.pack(">d", x).hex(), json.dumps(x)] for x in values]


def write_floats(out: Path) -> None:
    rows = ",\n".join(json.dumps(row) for row in float_corpus())
    (out / "floats.json").write_text("[\n" + rows + "\n]\n")


def verify_dir(prov, directory: Path) -> bool:
    files = sorted(directory.glob("*.json"))
    if not files:
        print(f"error: no *.json records in {directory}", file=sys.stderr)
        return False
    ok = True
    for path in files:
        rec = json.loads(path.read_text(encoding="utf-8"))
        result = prov.verify_record(rec)
        print(f"{path.name}: {'valid' if result else result}")
        ok = ok and result is True
    return ok


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--regulog-src", default=os.environ.get("REGULOG_CORE_SRC"),
                    help="regulog's packages/regulog-core/src folder (or set REGULOG_CORE_SRC)")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--verify", type=Path)
    args = ap.parse_args()
    if not args.regulog_src:
        ap.error("--regulog-src is required")
    prov = load_provenance(args.regulog_src)

    if args.verify:
        return 0 if verify_dir(prov, args.verify) else 1

    if args.check:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            write_python_fixtures(prov, out)
            write_floats(out)
            diff = []
            for rel in ["expected.json", "floats.json"] + [
                f"python-written/{p.name}" for p in (out / "python-written").glob("*.json")
            ]:
                if not (HERE / rel).is_file() or not filecmp.cmp(out / rel, HERE / rel, shallow=False):
                    diff.append(rel)
            committed = {p.name for p in (HERE / "python-written").glob("*.json")}
            diff += sorted(committed - {p.name for p in (out / "python-written").glob("*.json")})
            if diff:
                print("fixtures out of date: " + ", ".join(sorted(diff)), file=sys.stderr)
                return 1
        print("python-written fixtures are current")
    else:
        write_python_fixtures(prov, HERE)
        write_floats(HERE)
        print(f"wrote fixtures to {HERE}")

    if not verify_dir(prov, HERE / "rust-written"):
        print("error: rust-written records do not verify with regulog", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
