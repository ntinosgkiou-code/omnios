# OmniOS

[![tests](https://github.com/ntinosgkiou-code/omnios/actions/workflows/tests.yml/badge.svg)](https://github.com/ntinosgkiou-code/omnios/actions/workflows/tests.yml)
[![CodeQL](https://github.com/ntinosgkiou-code/omnios/actions/workflows/codeql.yml/badge.svg)](https://github.com/ntinosgkiou-code/omnios/actions/workflows/codeql.yml)
![python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)
[![license](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

An approval gateway for AI agents. It sits between an agent and the tools it calls, applies per-tenant rules,
waits for named people to approve when the rules say so, and writes every step to an append-only, signed log.
An auditor can check that log offline, with one standard-library Python file and a public key.

![Output of python -m omnios demo](docs/assets/demo.png)

*Output of `python -m omnios demo`, shortened. All data is invented.*

**Status:** development paused in October 2026. It has not run against a real agent or customer and has not had an
external security review. What is not proven is listed in [docs/KNOWN-LIMITS.md](docs/KNOWN-LIMITS.md).

## Quick start

```bash
pip install -r requirements.txt
python run_tests.py           # 175 tests, no network
python -m omnios demo         # two tenants, approvals, a tampered bundle, a rewritten log
python -m omnios ui-demo      # approver/auditor UI at http://127.0.0.1:8765/ui
```

The demo runs: a 4,000 EUR payment that needs two different approvers, a 25,000 EUR payment refused for exceeding the
ceiling, tenant B unable to read tenant A, a rule change that needs a second admin, an evidence pack verified offline,
the same pack with one field edited (fails), and an operator rewriting history, which both witnesses refuse.

## How it works

```text
 agent ──► gateway ─────────────────► append-only log (one per tenant)
           rules, limits,              leaf = SHA-256(0x00 | record)
           N distinct approvers        Merkle tree (RFC 9162), Ed25519-signed checkpoint
           refuse / wait / run                  │
                                                ▼
                                   witnesses (separate keys, separate hosts)
                                   cosign a checkpoint only if it extends
                                   the last one they saw
                                                │
                                                ▼
                               evidence bundle (.zip) ──► verify.py (offline)
```

A call goes through a fixed sequence: unknown tool, missing permission, risk class, deny rules, escalation rules,
limits (per day, week or month), then the number of distinct approvers. Anything that cannot be evaluated goes to a
human. The record of each step is written before the state changes; if the log write fails, the call fails.

```python
from omnios_sdk import OmniOS

gw = OmniOS("http://localhost:8000", api_key="...")

@gw.governed("payments.send")   # does not run until the rules allow it, or if the gateway is unreachable
def send_payment(iban: str, amount_eur: float): ...
```

## Design decisions

- **Record first, act second.** Writing to the log is on the hot path. That costs latency, and in return there is no
  action without a record.
- **Merkle tree, not a hash chain.** A chain makes you ship the whole log to prove one entry. A tree gives inclusion
  proofs for single records and consistency proofs between checkpoints, which is what the witnesses check.
- **Witnesses.** A signed log alone does not stop its operator from rewriting history and signing it again. A witness
  that remembers the last checkpoint it cosigned refuses any checkpoint that does not extend it.
- **Identity from the key.** The approver's identity and groups come from their API key (only its SHA-256 is stored),
  never from the request body, so an agent cannot approve its own call or approve twice under two names.
- **Rule changes are actions too.** In a `production` tenant, editing rules or keys needs a second admin and lands in
  the same log.
- **The verifier is one stdlib-only file.** An auditor can read it in an afternoon and does not have to trust my
  dependencies. Use your own copy, not the one inside the bundle.

## Observe mode

Run the rules over what an agent already did, without blocking anything:

```bash
python -m omnios tenant create --root data --id acme --name "Acme" --policy rules.json --agents "ap-agent:finance:pay"
python -m omnios observe import --root data --tenant acme --agent ap-agent --file export.csv
python -m omnios observe report --root data --tenant acme --out shadow-report.html
```

The report lists what would have passed, needed approval or been refused, and which tools no rule covers.
[Sample report](https://ntinosgkiou-code.github.io/omnios/shadow-report.html) (invented data).

## Layout

```text
omnios/          ledger, rules engine, tenants, FastAPI app, UI, evidence, verifier, witness, CLI
omnios/templates rule templates per use case
sdk/             Python SDK (@gw.governed, @gw.observed)
scripts/         end-to-end demo and README asset generation
tests/           175 tests, no network
docs/            ARCHITECTURE, EVIDENCE-BUNDLE-SPEC, WITNESS, OPERATIONS, KNOWN-LIMITS, FAQ
```

## Known limits

- Approvals are attested by the platform, not signed by the approvers. An operator holding the log key could add a
  false approval at the time of the action. Witnesses catch a rewritten past, not a false present. Approver-held keys
  are designed, not built.
- An agent that does not go through the gateway is invisible to it.
- No SSO, alerting, high availability, rate limiting or admin-key recovery.

Full list with severity: [docs/KNOWN-LIMITS.md](docs/KNOWN-LIMITS.md). More: [docs/FAQ.md](docs/FAQ.md),
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Related

[agentdryrun](https://github.com/ntinosgkiou-code/agentdryrun) holds the parts you do not have to trust me for: the
offline verifier, the witness service, the rules language and a local dry run over Claude Code history.

## License

[Apache-2.0](LICENSE).
