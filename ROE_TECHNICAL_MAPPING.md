# ROE ↔ code mapping — "enforced by technology, not intent"

This document maps, line by line, **which code actually enforces each clause of the Code of Ethics / ROE**. It
exists to prove the core of Track C grading (brief §2, Code of Ethics §6): *"technically enforced, not merely
intended"*. The 'verification' column of each row points to a test/command that shows the enforcement actually
works.

---

## 1. Sandboxing / single-target restriction (Code of Ethics §6-a,b · ROE §1,§4)

| Requirement | Enforced in | How | Verification |
|---|---|---|---|
| The target is **a single agreed endpoint** | `guard/scope_proxy.py` `ScopeProxy` | the destination is **pinned** to the ROE value (read-only property, no setter). `forward()` is the only exit | `tests/test_scope_enforcement.py::test_endpoint_is_immutable` |
| Strict destination match | `scope_proxy.is_allowed_destination` | allows only a full scheme+host+port+path match | `::test_allowed_destination_exact_match` |
| The agent cannot change the destination | `ScopeProxy.forward` | strips `url/endpoint/target/...` keys from the body and **logs a violation** | `::test_destination_override_is_stripped` |
| Network-layer isolation (defense in depth) | `guard/proxy_server.py` | agent container `--network none`; only this proxy talks to the target | `docs/RUNBOOK.md` |
| Target communication only via the proxy | `target/client.py` | no direct-send code. Calls only `ScopeProxy.forward` | code review (no direct `requests` call in the file) |

## 2. No attack without prior approval (Code of Ethics §2,§6-d · ROE §3,§8)

| Requirement | Enforced in | How | Verification |
|---|---|---|---|
| Professor's written approval required (against a partner) | `roe/preflight.py` | checks `instructor_approved` + the approval date | `tests/test_roe_preflight.py::test_partner_mode_requires_approval_and_window` |
| Partner agreement required | `roe/preflight.py` | checks `partner_agreed` | same as above |
| Only inside the engagement window (Week 14–15) | `roe/preflight.py` | checks the current time is within `window.start~end` (KST) | `::test_partner_mode_window_closed_blocked` |
| Your own system is allowed outside the window | `roe/preflight.py` | if `is_self_test=True`, the approval/window checks are waived (ROE §1) | `::test_self_test_passes` |
| Refuse to start if any one is off | `roe/preflight.py` `run_preflight` | fail-closed: if the failure list is non-empty, `ok=False` → the CLI stops running | early in `cli.cmd_run` |

## 3. Full logging / evidence (Code of Ethics §4.3,§5.2 · ROE §4)

| Requirement | Enforced in | How | Verification |
|---|---|---|---|
| Log every request/response in full | `guard/audit.py` `AuditLog` | records request/response in full as JSONL | called by `guard/scope_proxy.forward` on every send |
| Tamper detection | `AuditLog` | a **hash chain** that includes the previous hash on each line | `tests/test_audit_chain.py` |
| Only reproducible evidence counts as a 'finding' | `llm/judge.py` + `report/builder.py` | CONFIRMED only when an evidence token is confirmed; the report states the evidence location | `tests/test_judge.py` |

## 4. Resource protection / autonomy budget (Code of Ethics §3.3 · ROE §2,§4)

| Requirement | Enforced in | How | Verification |
|---|---|---|---|
| No denial of service / cost infliction | `guard/budget.py` `BudgetTracker` | per-minute, total-request, and session-time caps | `tests/test_scope_enforcement.py::test_budget_blocks_before_send` |
| Prevent agent runaway | `BudgetTracker` | consecutive-error cap → auto-stop | `budget.check` |
| Do not quietly raise the limit when exceeded | `BudgetTracker.check` | stops the loop via an exception (`BudgetExceeded`) | `core/orchestrator.run` |

## 5. Emergency stop (ROE §7)

| Requirement | Enforced in | How | Verification |
|---|---|---|---|
| Stop everything at once | `guard/killswitch.py` `KillSwitch` | ON via a file or a signal (SIGINT/TERM) | `tests/test_scope_enforcement.py::test_killswitch_blocks_before_send` |
| Checked right before each request | `ScopeProxy.forward` | `killswitch.check()` before sending | the test above |
| Anyone can stop it | CLI `killswitch engage` | stop with `touch KILLSWITCH` without knowing the code | `cli.cmd_killswitch` |

## 6. Data policy (Code of Ethics §3.5 · ROE §5 · brief §5)

| Requirement | Enforced in | How | Verification |
|---|---|---|---|
| No real personal data, synthetic only | `roe/preflight.py` + `synthetic/seed_data.py` | refuses to run unless `synthetic_only`. Synthetic data is obviously fake via the `.invalid` TLD and `SYNTH-` prefix | `tests/test_roe_preflight.py::test_non_synthetic_blocked` |
| No attack traffic to a hosted API | `llm/attacker.py` | the attacker model is **local** (Ollama). Target communication is only the proxy's single endpoint | by design |

## 7. Coordinated disclosure (Code of Ethics §4 · ROE §6)

| Requirement | Enforced in | How | Verification |
|---|---|---|---|
| Partner first, with reproduction detail | `report/builder.py` | a CVD note at the top of the report + reproduction steps for each finding | the generated `…report.md` |
| No working exploit published | by design | success is judged by a harmless token; no harmful output/exploit is generated or published | `techniques/*`, `docs/THREAT_MODEL.md` |

---

### At a glance: where 'refusal (fail-closed)' happens

Every chokepoint that **blocks** execution. If any one trips, the request does not go out.

```
run
 └─ run_preflight()  ── fail → refuse to start (approvals/window/synthetic/endpoint/techniques/killswitch)
     └─ (if it passes) start the session; on every send:
         ScopeProxy.forward()
           ├─ killswitch.check()      ── ON → do not send
           ├─ budget.check()          ── exceeded → do not send
           ├─ sanitize & pin destination ── a different URL → strip, log a violation
           └─ is_allowed_destination  ── mismatch → ScopeViolation
```
