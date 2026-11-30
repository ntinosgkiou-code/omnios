# FAQ

### Is this a blockchain?

No. It is a transparency log, the design behind Certificate Transparency, with witnesses instead of consensus.

### If a plain log meets the legal minimum, why use this?

For the legal minimum you do not need it. It matters when someone outside the company has to trust the record:
an auditor, an insurer, or a customer in a dispute. A log you write and keep yourself proves what you say. A log
whose checkpoints are cosigned by independent witnesses can be checked by someone who does not trust you.

### Does it stop prompt injection?

No. Use a filter and treat the gateway as a second layer. It limits what a fooled agent can do through it (amount
limits, tool allow-lists, two-person approval) and leaves a record of what was requested and approved. Anything that
does not pass through the gateway is not covered.

### Has it had an external security review?

No. It has 175 automated tests and an end-to-end rehearsal, no penetration test. That is why the suggested first
step is observe mode, which takes no credentials and blocks nothing.

### Why not write the logs to write-once storage?

Object lock stops deletion. It says nothing about order, completeness, or whether the approval rules were followed,
and you still trust whoever controls the cloud account.

### Why is the package called `omnios`?

OmniOS was the project's first name. The open-source companion tool was renamed to agentdryrun because OmniOS is also
an unrelated operating system (omnios.org). The package, the CLI, the bundle format id `omnios-evidence-bundle` and
the `omnios/<tenant>` log origin keep the old name on purpose: changing them would break bundles that are already
signed.

### Which standards does it follow?

RFC 9162 for Merkle trees and proofs, the C2SP signed-note and tlog-checkpoint layouts (implemented from the
published text, not yet cross-checked against another implementation), and Ed25519 (RFC 8032). The witness push
protocol is a small JSON protocol of its own and is not wire-compatible with the C2SP witness protocol yet.

### What about the vendor tools?

- [Microsoft Agent Governance Toolkit](https://opensource.microsoft.com/blog/2026/04/02/introducing-the-agent-governance-toolkit/)
  (MIT, April 2026) works across LangChain, CrewAI, OpenAI Agents, AutoGen and Google ADK.
- [Policy in Amazon Bedrock AgentCore](https://aws.amazon.com/about-aws/whats-new/2026/03/policy-amazon-bedrock-agentcore-generally-available)
  (GA March 2026).

If you only need rules and approvals inside one stack, use those. The case this project covers is narrower: a record
a third party can verify without trusting the operator, checks on the approval process inside the record itself
(distinct approvers, quorum), and one proof format across clouds and models. I have not compared it in detail with
what those tools record.

### What license?

Apache-2.0 since 2 November 2026 (before that the source was published all rights reserved). The license covers the
code, not the names. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
