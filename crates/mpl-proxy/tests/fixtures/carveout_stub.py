#!/usr/bin/env python3
"""A minimal carveout MCP stdio server for the gate tests.

Speaks just enough JSON-RPC over stdio for mpl's carveout gate: `initialize`,
`notifications/initialized`, `tools/call` for `check_action`. The verdict is
chosen with CARVEOUT_STUB_VERDICT (compliant, violation, escalate or
not_applicable), and the facts the caller actually sent are echoed back inside
the decision record's `inputs`, so a test can assert the argument mapping.
"""

import json
import os
import sys

VERDICT = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("CARVEOUT_STUB_VERDICT", "compliant")


def decision_record(facts: dict) -> dict:
    # Echo the received facts so tests can assert the argument mapping, and name
    # one rule per fact so the rule ids carry the value too.
    return {
        "verdict": VERDICT,
        "decision_id": "stub-decision-id",
        "inputs": facts,
        "findings": [
            {"rule": f"stub-rule.{name}.{value}", "kind": "violation"}
            for name, value in facts.items()
        ],
        "reasons": [],
    }


def reply(ident, result):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": ident, "result": result}) + "\n")
    sys.stdout.flush()


if VERDICT == "hang":
    # Never answers, even the handshake: the gate must time out and kill us.
    import time
    time.sleep(120)

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        msg = json.loads(line)
    except json.JSONDecodeError:
        continue
    if "id" not in msg:
        continue  # a notification (e.g. notifications/initialized): nothing to answer
    method = msg.get("method", "")
    ident = msg["id"]
    if method == "initialize":
        reply(
            ident,
            {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "carveout-stub", "version": "0"},
            },
        )
    elif method == "tools/call":
        args = (msg.get("params") or {}).get("arguments") or {}
        if args.get("pack") == "unreachable-pack":
            reply(ident, {"content": [], "isError": False})  # shape the gate must reject
            continue
        if VERDICT == "error":
            # The text parses as a perfectly good *compliant* record, so only
            # trusting isError over it keeps this from forwarding the call.
            reply(
                ident,
                {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {
                                    "verdict": "compliant",
                                    "decision_id": "stub-error",
                                    "findings": [],
                                    "reasons": [],
                                }
                            ),
                        }
                    ],
                    "isError": True,
                },
            )
            continue
        record = decision_record(args.get("facts") or {})
        reply(ident, {"content": [{"type": "text", "text": json.dumps(record)}], "isError": False})
