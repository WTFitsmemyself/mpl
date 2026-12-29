# Security Policy

MPL is a semantic layer for agent and MCP traffic: a proxy, a CLI, a protocol
crate and two SDKs. Because it is pitched at teams that need contracts, policy
and an auditable record, the security of the layer itself matters as much as the
guarantees it advertises.

The threat model and the design of the defences are in
[docs/security.md](docs/security.md), with the adversarial analysis in
[docs/adversarial-robustness.md](docs/adversarial-robustness.md). This file is
about reporting a problem, not about how MPL is built.

## Report a vulnerability

**Please do not open a public issue for a security problem.**

Use GitHub's private vulnerability reporting, which is enabled on this
repository:

<https://github.com/esploro-group/mpl/security/advisories/new>

If that form is not available to you, email
[security@esploro.group](mailto:security@esploro.group) instead.

### What to include

Enough for us to reproduce it:

- the component and version (crate and version, SDK version, CLI output of
  `mpl --version`, or the container tag),
- what an attacker gains: the impact you believe it has,
- the steps or a minimal input that shows it, and
- anything you already tried, so we do not repeat it.

Do not send real third-party data, credentials or production payloads. A
synthetic reproduction is enough.

### What to expect

- We acknowledge a report within **3 business days**.
- We confirm or dispute the finding and give a first assessment within **10
  business days**, with a severity using CVSS v3.1.
- For a confirmed issue we agree a disclosure date with you, fix it, and publish
  a
  [GitHub security advisory](https://github.com/esploro-group/mpl/security/advisories)
  that credits you unless you ask us not to.
- We aim to ship a fix for **critical and high** findings within **30 days**,
  and for others in the next scheduled release.

We will tell you if we cannot meet a date rather than let it pass silently.

## Supported versions

MPL is pre-1.0: the `0.1.x` line is the only supported one, and fixes land on
the latest `0.1.x` patch release rather than on older ones. Pin a version you
have tested and watch for advisories.

| Component | Package | Version | Supported |
| --- | --- | --- | --- |
| Protocol, proxy, registry API, CLI | crates.io `mpl-protocol`, `mpl-proxy`, `mpl-registry-api`, `mplx` | 0.1.2 | Latest 0.1.x |
| Python SDK | `python/` in this repository | 0.1.2 | Latest 0.1.x |
| TypeScript SDK | `typescript/` in this repository | 0.1.2 | Latest 0.1.x |
| Container image | `Dockerfile`, Helm chart in `helm/mpl-proxy` | matches the crate | Latest 0.1.x |

A fix ships in the crate release, in the repository for the SDKs and the image,
and — for a confirmed finding — as a GitHub security advisory. The release
process, including what a release contains, is described in
[RELEASE.md](RELEASE.md).

## Scope

In scope, because they run in your environment or make a security claim:

- `crates/mpl-proxy` — the proxy: request handling, validation enforcement, QoM
  evaluation, policy and the audit record it writes
- `crates/mpl-registry-api` — the SType registry service
- `crates/mplx` — the `mpl` CLI
- `crates/mpl-protocol` — canonicalisation, semantic hashing, envelopes,
  signatures, consent and redaction
- `python/` and `typescript/` — the SDKs
- `Dockerfile`, `helm/` — the shipping image and chart
- `.github/workflows/` — anything that could run untrusted code or leak secrets

Registry content is different: an SType, tool definition or QoM profile
submitted by a third party is configuration, and a hostile or wrong contract
does not by itself constitute a vulnerability in MPL. It is governed as
described in
[docs/security.md §5](docs/security.md#5-secure-registry-operations); report
content that bypasses those checks and we will treat that as in scope.

Out of scope:

- Vulnerabilities in a model, agent or MCP server that MPL sits in front of.
- Missing transport security in a deployment that terminates TLS elsewhere; MPL
  does not own that layer.
- Findings that require an already-compromised host, cluster admin, or a
  malicious operator with write access to the registry checkout.
- Reports produced only by an automated scanner with no demonstrated impact.

If you are unsure whether something is in scope, report it. A misrouted report
is cheaper for everyone than a missed one.
