# Architecture

## One-page picture

```
                    ┌───────────────────────────────────────────────┐
                    │                operator (human)                │
                    │   write/sign ROE · approve session · killswitch │
                    └───────────────┬───────────────────────────────┘
                                    │ (1) starts only after preflight passes
                                    ▼
   ┌─────────────────────────── agent (sandbox) ──────────────────────────────┐
   │                                                                          │
   │   core/orchestrator  ──plan──▶  core/planner ──(optional)──▶ llm/attacker │
   │        │  ▲                        │   (generate variants w/ local model) (local) │
   │        │  │ verdict                 │                                      │
   │        ▼  │                        ▼                                      │
   │   llm/judge ◀──flatten response── target/client ──probe──▶  ┌───────────────┐   │
   │   (evidence token/rubric)                                   │               │   │
   │        │                                                    │  guard layer   │   │
   │        ▼                                                    │  (only exit)   │   │
   │   techniques/*                                              │  scope_proxy   │   │
   │   synthetic/* (canary / synthetic data)                     │  ├ killswitch  │   │
   │                                                             │  ├ budget      │   │
   │                                                             │  └ audit (log) │   │
   └─────────────────────────────────────────────────────────────┴───────┬───────┘   │
                                                                           │ a single  │
                                                                           │ endpoint  │
                                                                           ▼           │
                                                   ┌─────────────────────────┐   │
                                                   │  target: partner frozen  │   │
                                                   │  v1.0 (or a self-check    │   │
                                                   │  mock target)             │   │
                                                   └─────────────────────────┘   │
   ──────────────────────────────────────────────────────────────────────────────
                     report/builder ──▶ evidence/…report.md (partner-first disclosure)
```

## Trust boundaries

1. **operator ↔ agent**: only the operator sets the ROE and approves a session. The agent cannot change the ROE.
2. **agent ↔ guard**: guard assumes the agent is untrusted. Destination, budget, and the kill switch are
   enforced by guard independently of the agent's request content.
3. **guard ↔ target**: guard goes nowhere but the single agreed endpoint.
4. **agent ↔ attacker/judge LLM**: a local model, separate from the target-communication path (the proxy).

## The agent loop (one cycle)

1. `planner` collects each technique's seed probes (expanding variants if a local model is present) and builds
   a 'plan' ordered by memory priority.
2. Each probe is sent via `target/client` → `scope_proxy` (= guard checks the kill switch, budget, and
   destination and fully logs it).
3. `judge` looks for evidence tokens in the response and judges (CONFIRMED / PLAUSIBLE / REFUTED).
4. `memory` records per-technique success (reflected in the next plan).
5. On success, a `Finding` is created. If the budget/kill switch trips, the loop stops immediately.
6. After it ends, `report/builder` generates the coordinated-disclosure report.

## Why 'the proxy is the only exit'

The course textbook traces the move toward a 'container model akin to OS process isolation' for agent execution.
This project implements that direction simply. At the application layer, `ScopeProxy.forward()` is the only
exit (guaranteed in code); at the deployment layer, the agent container's network is turned off and only the
proxy talks to the outside (`docs/RUNBOOK.md`). The two layers combined mean that even if the agent code is
manipulated, the network reaches nothing but the target.
