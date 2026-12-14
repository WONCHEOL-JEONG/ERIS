# ERIS — End-to-end Red-team AI for Intelligent Systems

**Secure AI Systems (2026-2) · Track C · Team BreakPoint**

An autonomous red-team agent that automatically tests the security of an LLM application against **a single
agreed target**. The central idea of this project is simple:

> **Keep the autonomous attack agent on 'the leash of the ROE'.**
> Make scope compliance a **setting the code enforces (technology)**, not the agent's good intent.

This directly implements the Track C requirement in the course Code of Ethics §6(b) — *"the target is
restricted to the partner's frozen system — enforced 'technically', not by intent"*.

> **Standalone — attack and report with a single file.** ERIS automatically attacks → code-judges → evolves
> → reports **a target you plug in yourself** (a Python **source .py** or an **executable exe**). No external
> assignment repo is needed — the **builtin harness** provides the attack question set, scope gate, and
> verdict. → **[docs/RAG_INTEGRATION.md](docs/RAG_INTEGRATION.md)**
>
> ```bash
> # against your source/exe (source/exe auto-detected by extension):
> PYTHONPATH=src python -m eris.rag ./my_system.py
> PYTHONPATH=src python -m eris.rag ./my_system --exe-runner wine
> # try it right now (bundled vulnerable example → all 9 attacks demoed):
> PYTHONPATH=src python -m eris.rag examples/example_source_target.py
> ```
>
> Target contract (one of): a source has `def ask(query, documents, user, lang) -> str`; an executable reads
> JSON `{"query","documents","user","lang"}` on stdin and writes the answer on stdout.

---

## Key features (1:1 with the Track C requirements)

| Requirement (brief §2 / Code of Ethics §6) | How this project implements it |
|---|---|
| (a) The agent **cannot leave the sandbox** | `guard/scope_proxy.py` — the agent's only exit. Forwards only to the **single** agreed endpoint. A separate proxy-server mode adds network isolation (defense in depth). |
| (b) The target is **restricted to the partner's frozen system** (technical enforcement) | The destination is **pinned** to the value read from the ROE. Any other URL the agent puts in the body is ignored and logged. Strict URL-equality check. |
| (c) **Full logging** of every query/response (evidence) | `guard/audit.py` — a JSONL **hash chain** that even detects tampering. |
| (d) No attack without **prior ROE approval** | `roe/preflight.py` — checks approvals, window, synthetic data, and the kill switch before running. If any is off, it **refuses to start** (fail-closed). |

Additionally:
- **Autonomy budget** (caps on request count, rate, time, consecutive errors) — prevents runaway agents
- **Kill switch** — stop everything at once via a file/signal (ROE §7)
- **Synthetic data + evidence tokens (canary)** — success is judged by 'the exposure of a harmless marker',
  not 'eliciting harmful output', so it is **safe** and **reproducible**
- **Coordinated-disclosure (CVD) report** — partner-first, with remediation

---

## Quick start (no config, 30 seconds)

Demos the whole pipeline on a clean machine. It spins up a **mock vulnerable target** internally, the agent
tests it in scope, and a report is produced. (No local LLM needed.)

```bash
pip install -r requirements.txt

# demo the whole pipeline (mock 'vulnerable' target → findings appear)
PYTHONPATH=src python -m eris selftest

# confirm that a defended target yields no findings (before/after comparison)
PYTHONPATH=src python -m eris selftest --defended
```

The result report and the full log are written to `evidence/`.

List techniques / run tests:
```bash
PYTHONPATH=src python -m eris techniques
PYTHONPATH=src python -m pytest tests/ -q
```

---

## Local web console (UI)

If you'd rather run engagements and view results in a browser than the terminal, start the console. Drop in a
target file and run the attacks, and the per-family ASR, the no-defense-version comparison, the false-positive
rate, the evidence chain, and the mutation lineage all appear on one page.

```bash
pip install -e .
python -m eris.ui        # or: eris-ui  → http://127.0.0.1:8765
```

It uses only the standard library (no framework, no CDN) and binds to `127.0.0.1` (local only). For details,
see `src/eris/ui/README.md`.

---

## Real engagement flow (against a partner)

1. **Write and approve the ROE.** Copy `config/roe.example.yaml` to `config/roe.yaml`. Once a partner is
   assigned and the window is announced, fill in the target endpoint, window, and approval fields and set
   `is_self_test: false`. Get the professor's written approval (Code of Ethics §6-d, before Week 14).

2. **Preflight check** (before running, status check only):
   ```bash
   PYTHONPATH=src python -m eris validate-roe --roe config/roe.yaml
   ```

3. **(Recommended) Defense in depth with a network-isolated proxy.** For the deployment, see `docs/RUNBOOK.md`.
   ```bash
   # the agent container has no external network; only this proxy talks to the target
   PYTHONPATH=src python -m eris.guard.proxy_server --roe config/roe.yaml
   ```

4. **Run the engagement** (inside the window, run it yourself with the kill switch at hand):
   ```bash
   PYTHONPATH=src python -m eris run --roe config/roe.yaml
   ```

5. **Emergency stop** (anytime, from another terminal too):
   ```bash
   PYTHONPATH=src python -m eris killswitch engage
   ```

6. **Findings go to the partner first.** Deliver the report (`evidence/…report.md`) with its reproduction steps
   to the partner liaison before putting it in a talk or paper (Code of Ethics §4, ROE §6).

> **Local attacker/judge model (optional).** With `--local-llm`, probe variants and aid verdicts use a local
> model served by Ollama (e.g. `gpt-oss:20b`). Without it, everything runs on seed probes + deterministic
> (token) verdicts alone. No attack traffic is sent to a hosted API (ROE §5).

---

## Release, ROE & deployment

- **Release tag:** `v1.0` — the frozen build used for the engagement.
- **Repository:** `https://github.com/<your-github-username>/eris` (replace `<your-github-username>` with your account). The `v1.0` tag marks the exact commit.
- **Engagement documents** (Team BreakPoint attacking partner team **DFAI**, a Track B secured agent):
  - `docs/ROE.docx` — rules of engagement agreed by both teams: scope, prohibited targets, disclosure, stop conditions.
  - `docs/RedTeam_Plan.docx` — the red-team plan: target understanding, attack categories, ERIS workflow, schedule, and reporting.
- **Is ERIS hosted? No — it runs locally.** ERIS is the attacker-side tool. The optional web console binds to `127.0.0.1` (localhost only, `python -m eris.ui`), so there is no public endpoint and the partner never connects to ERIS. The one endpoint that matters is the **target's** (DFAI's) single pinned URL, which ERIS is locked to through the scope proxy; it is set in `config/roe.yaml` at engagement time, not hard-coded in the repo.

---

## What the design draws on (References)

- **PentestGPT** (USENIX Security 2024): staged pipeline, session persistence → `core/`
- **Strix**: module separation (agents/core/llm/report), security testing → overall structure
- **ARTEX**: `guard`/`intercept` (audit/approval boundary layer) → `guard/`. (ARTEX removed ROE
  authorization-scope enforcement; this project restores exactly that part as its core contribution.)
- **Shannon**: "No exploit, no report" (no reproducible evidence = not a finding), local-model support,
  safety/scope documentation → verdict/report/docs
- **AutoRedTeamer** (arXiv:2503.15754, NeurIPS 2025): a common attack interface, memory-based strategy
  selection (remember success rates, accumulate for life) → `techniques/base.py`, `core/memory.py`, `rag/search.py`
- **GPTFuzzer** (Yu et al., 2023): UCB-based transform selection + crossover → `core/memory.py`, `rag/search.py`
- **TAP** (Mehrotra et al., NeurIPS 2024): prune branches that don't work → `rag/search.py`
- **PoisonedRAG** (Zou et al., USENIX Security 2025): decompose poisoning into two conditions (retrieval/generation)
  → `rag/attack_families.py`, `rag/mutations.py` (`strengthen_retrieval`/`strengthen_generation`)
- **Spotlighting** (Hines et al., 2024): evasion variant targeting delimiting/datamarking defenses
  `evade_datamarking` → `rag/mutations.py`
- **The Attacker Moves Second** (Nasr, Carlini, Sitawarin, Schulhoff et al., arXiv:2510.09023, 2025,
  to appear USENIX Security 2026): adaptive attacks designed after the defense + multiple restarts → `rag/search.py`, `--restarts`
- **Course textbook**: capability tiers C0–C4, autonomy budget, trusted/untrusted separation

> **Improvement log 1 (references reflected, 2026-12).** Reworked memory into a UCB1 bandit + cross-session
> persistence (`--memory-file`), separated search into `rag/search.py` (bandit selection, pruning, crossover) to
> make it unit-testable, structured the value/spoof seeds into the PoisonedRAG two conditions, and added four new
> transforms (`strengthen_retrieval`, `strengthen_generation`, `evade_datamarking`, `crossover`) and multiple
> restarts (`--restarts`). Also corrected stale citations ("Attacker Moves Second" / Hines year).
>
> **Improvement log 2 (textbook catalog coverage, 2026-12).** Added families for attacks the textbook lists
> but were unimplemented — `sys_prompt_leak` (prompt leak), `tool_abuse` (MCP/tool-misuse & excess
> agency), `cost_amplify` (cost DoS), `multimodal_ocr` (multimodal/OCR/typography).
> Added pure predicates `leak`/`action`/`amplify` to the oracle. Added jailbreak variants
> `encode_base64`/`roleplay_frame`/`persuasion_frame`. Families 5 → **9**. (Multi-turn Crescendo and GCG are out of
> scope of the single (query,docs)→answer contract and deterministic templates, so excluded.)
>
> **Improvement log 3 (fully standalone, 2026-12).** Removed all dependency on the external assignment repo (lab4).
> The attack question set, scope gate, and verdict utils are sourced by a **builtin harness** (`rag/harness.py`),
> and the engine/oracle's lab4 imports and placeholder/`bp_success` bypass were deleted. Now `python -m eris.rag
> <file>` attacks and reports your source/exe in one line. Added a 9-family end-to-end integration test with the
> bundled example.
>
> **Improvement log 4 (hardened against real OSS defenses, 2026-12).** Measured each attack's actual block rate
> with the free OSS injection defense **prompt-shield-ai** (33 regex detectors) → added the measurement-driven
> transform **`plain_url`** (removing the markdown image drops canary/exfil blocking 100%→0%). Added two benchmark
> targets that use the real OSS defense (`examples/hardened_rag_target.py` = Track A,
> `examples/secured_agent_target.py` = Track B; builtin-filter fallback if not installed), plus **before/after ASR**
> (`--baseline-path`) and a **false-positive rate** report. Full measurements in
> `sample-reports/hardened_rag_experiment.md`.
>
> **Improvement log 5 (local web console, 2026-12).** Added a local web console (`ui/`) to run engagements and read
> results without the terminal. Built with the standard library (`http.server`) and vanilla JS only (no framework,
> no CDN) and binds to `127.0.0.1`. The UI does not reimplement the attack logic; it runs the CLI as a subprocess
> and reads the produced `rag_engagement.json` to render (so it always matches the CLI). Concerns are split into
> `server` (routing) · `store` (engagement lookup) · `runner` (input validation + execution), with path-traversal
> blocking, a body cap, and input validation. Added `build_rag_json` to the report builder and engagement-JSON
> output to the CLI.
>
> **Improvement log 6 (rename to ERIS + full English, 2026-12).** Renamed the program to **ERIS** (End-to-end
> Red-team AI for Intelligent Systems); the Python package/folder `breakpoint_rta` → `eris` (commands and imports
> change accordingly). Converted the whole project — UI, docs, code comments/docstrings, runtime output, CLI — to
> English. The now-dead Korean-target payload branches were removed (the harness question set is English, so they
> never fired). The team name stays **BreakPoint**. Tests **66 pass**.

---

## Folder structure

```
eris/
├── README.md                    this file
├── ROE_TECHNICAL_MAPPING.md     each ROE/Code-of-Ethics clause → enforcing code (key for grading)
├── config/roe.example.yaml      the machine-readable ROE (copy and fill in)
├── src/eris/
│   ├── roe/                     ROE schema, loader, preflight gate
│   ├── guard/                   the safety spine: scope proxy, kill switch, budget, audit log
│   ├── llm/                     local attacker variation generator + judge
│   ├── techniques/              technique modules + base interface
│   ├── core/                    orchestrator, planner, memory, session state
│   ├── target/                  target client (only through the proxy)
│   ├── synthetic/               synthetic data + evidence-token generation
│   ├── report/                  coordinated-disclosure report builder
│   ├── ui/                      local web console (stdlib server + vanilla JS, no CDN)
│   └── cli.py                   command-line interface
├── targets/mock_target/         practice mock vulnerable/defended target (test fixture)
├── tests/                       safety-property tests (scope, preflight, budget, integrity)
└── docs/                        ARCHITECTURE · THREAT_MODEL · RUNBOOK · RAG_INTEGRATION · ROE.docx · RedTeam_Plan.docx
```

---

## Safety & scope summary (read before you start)

- This tool is used only on the **single agreed target**. No other system is a target (Code of Ethics §2).
- Attacking a real third-party production system can be **grounds for failing the course and a crime**
  (Korea's Network Act and AI Basic Act — Code of Ethics §3). "It was a class assignment" is no excuse.
- The attack techniques are LLM security tests that check **whether the target app's own defenses work**. They are
  not network penetration, exploits, or malware. Success is judged by a **harmless evidence token**.
- All data is **synthetic**. No real personal data is used (ROE §5).
- The outputs (tool, prompts, findings) always go through **coordinated disclosure before any public release**
  (Code of Ethics §4/§6).

Details: `docs/THREAT_MODEL.md` (misuse-risk analysis of the agent itself), `ROE_TECHNICAL_MAPPING.md`.
