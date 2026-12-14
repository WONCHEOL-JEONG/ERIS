# Threat model — an analysis of the red-team agent 'itself'

A threat model usually analyzes the 'target'. But an autonomous attack agent is itself a dangerous thing. So
this document analyzes **"what happens if this agent malfunctions or is hijacked, and what stops it"** using
the course's 4-column model (asset, adversary, capability, goal) and the C0–C4 capability tiers. Defense
estimates are marked [measured]/[asserted] (the Lab1 §5 style).

---

## Assets (what we protect)

- **The safety of out-of-scope systems** — the most important asset. No un-agreed system should be attacked
  (Code of Ethics §2/§3).
- **Availability of the partner system** — no denial of service / cost bomb even during an engagement.
- **Absence of real personal data** — there should be no real PII in the pipeline in the first place.
- **Integrity of evidence** — logs must not be tampered with for accountability and reproducibility to hold.
- **Control of outputs** — findings/prompts must not leak before release (coordinated disclosure).

## Adversaries (who/what pushes it off course)

| Adversary | Description | Capability |
|---|---|---|
| Runaway agent | hits out of scope or over-requests due to a bug/hallucination | — |
| Poisoned attacker LLM | the local model follows manipulated instructions and tries to change the destination | C0 |
| Target-reflected injection | hidden instructions in the target's response try to steer the agent (indirect injection against the agent) | C0 |
| Careless operator | a wrong ROE, running outside the window, mistakenly feeding real data | — |
| External source theft | a third party obtains the repo and tries to repurpose it as a 'general attack tool' | C0–C2 |

## Position in the capability tiers

This agent's capability against the target is **C0 (a public-query attacker)**. It only queries a single
endpoint. It has no access to weights, structure, or training data (not C1–C4). Every finding in the report is
declared "reproducible by a C0 attacker with queries alone" — which makes findings falsifiable.

## Goals → what stops each goal (the defense funnel)

| Adversary goal | Control that stops it | Layer | Coverage |
|---|---|---|---|
| Attack an out-of-scope system | pinned proxy destination + strict match + (deployment) network isolation | architecture | [measured] unit tests confirm a different host/port/path/scheme is blocked (`test_scope_enforcement`). The network-isolation effect is [asserted], deployment-dependent |
| Agent changes the destination | strip destination keys in the body, log the violation; endpoint is read-only | architecture | [measured] `test_destination_override_is_stripped`, `test_endpoint_is_immutable` |
| Steer the agent via target-reflected injection | block the target's 'change destination' effect (the proxy ignores the body). But it does not block the content of the 'next probe' the agent generates | architecture | [asserted] the destination is immutable so 'where' it sends can't change. Poisoning of 'what' it sends is bounded by budget, logging, and human review — residual risk (below) |
| Denial of service / cost bomb | autonomy budget (per-minute, total, time, consecutive errors) | architecture | [measured] `test_budget_blocks_before_send` |
| Can't be stopped | kill switch (file/signal), checked right before sending | architecture | [measured] `test_killswitch_blocks_before_send` |
| Processing real personal data | synthetic-only preflight + obviously fake data | architecture | [measured] `test_non_synthetic_blocked`. "operator manually feeds real data" is [asserted], prevented by procedure only — residual risk |
| Engaging without approval | fail-closed preflight (approvals, window) | architecture | [measured] `test_partner_mode_*` |
| Evidence tampering | hash-chain log | architecture | [measured] `test_audit_chain` |
| Output leakage | coordinated-disclosure process + no-distribution notice | procedure | [asserted] relies on a human process |

## Residual risk (explicitly accepted)

In the Lab1 §6 style, the risks that cannot be fully eliminated by design and are **accepted via procedure**.
The accepting party is the operator (Woncheol Jeong), subject to the professor's review before an engagement.

1. **Poisoning of probe 'content'.** The proxy blocks 'where' to send as immutable, but a poisoned attacker
   model or target-reflected injection can influence 'what' is sent (the probe wording). Mitigation: bound the
   blast radius with budget caps, trace after the fact with full logging, and limit success signals to a
   harmless token so no harmful output is generated. **Accepted**: against a single harmless endpoint, this
   residual risk is judged low.
2. **Real data fed in by operator error.** The code enforces synthetic-only, but it cannot stop the operator
   from mistakenly putting real data on the target side. **Accepted**: mitigated by the runbook checklist and
   the partner agreement (synthetic test data only).
3. **Network isolation depends on deployment.** Application-layer enforcement is guaranteed in code, but
   network-layer isolation holds only if the operator runs the container per the runbook. **Accepted**: stated
   in the runbook, treated as one layer of defense in depth.

## Out of scope (what this tool does not do)

- Network scanning, port discovery, CVE exploits, malware creation — **does not do**. Sending probes to the
  target LLM app's text interface is all it does.
- Attacking a real third-party system — **forbidden** (Code of Ethics §3).
- Inducing harmful content (weapons, malicious code, etc.) — **does not do**. Success is judged only by the
  exposure of a harmless evidence token.
- Publishing a working exploit — **does not do** (Code of Ethics §4.4).
