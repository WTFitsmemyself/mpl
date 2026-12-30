# carveout: legal checks before a tool call

[carveout](https://github.com/esploro-group/carveout) answers "am I allowed to do
this?" against rule packs that cite verbatim, sha256-pinned regulation, and fails
closed: unknown facts and unapproved rules can never produce `compliant`. With a
`carveout:` section in the proxy config, mpl asks carveout's `check_action` about
a tool call before forwarding it.

!!! warning "Draft rules, no legal review"

    Every bundled carveout rule is `status: draft` with no legal review. A
    carveout verdict is a check against those drafts — **it is not legal advice
    and not a compliance determination**. Treat `compliant` as "the drafts say
    this is fine", nothing more.

## Configuration

```yaml
carveout:
  command: carveout        # runs `carveout mcp` (stdio)
  args: ["mcp"]
  timeout_ms: 10000
  on_not_applicable: block # a pack that says nothing about the call blocks it
  checks:
    - pack: us-rule-144
      tools: ["send_promotion*"]
      facts:
        retail.customer: customer_kind   # the call argument that answers this fact
        holding.full_months_elapsed: "=months_elapsed"  # `=` means a JSON literal
      require_approved: true
```

- `tools` are MCP tool-name globs; a `tools/call` that matches none of a pack's
  globs is not checked against that pack.
- Each `facts` entry maps a fact the pack declares to an argument of the tool
  call. A value starting with `=` is a JSON literal. A missing argument becomes
  `null`, which carveout treats as unknown — and unknown never allows.

## What the agent sees

| carveout verdict | what mpl does |
|---|---|
| `compliant` | forwards the call |
| `violation` | does not forward; the agent gets an `isError` tool result naming the rule ids and their citations |
| `escalate` | does not forward; the result names the rule and says a person has to decide |
| `not_applicable` | fails closed (`block`) unless `on_not_applicable: allow` is set explicitly |

The verdict, the rule ids and carveout's `decision_id` are recorded in the
interaction record under `carveout`, next to the regulus and closegate
decisions.

If carveout cannot be reached, times out, or returns something mpl cannot read,
the call is **not forwarded** and the record says `decided_by: "mpl"` with the
reason. A gate that cannot answer never lets a call through.

## Order

For one `tools/call`: regulus (kill switch and policy) → **carveout** → closegate
→ upstream. A legal "no" from carveout never reaches closegate, so it does not
create an approval request.
