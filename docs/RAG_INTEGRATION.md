# RAG red-team integration: ERIS attacks 'the target you provide'

The ERIS autonomous red-team agent automatically **attacks → code-judges → evolves → reports** **a target you
plug in** (source code or an executable). It is **standalone** — no external assignment repo is needed (the
builtin harness provides the attack question set, scope gate, and verdict). It is not tied to a particular
defense config, matching the real situation where a partner system is delivered as source/exe.

---

## How to plug in the attack target — one of two

| Kind | What | How to pass it |
|---|---|---|
| `source` | your Python source (.py) | `python -m eris.rag my_system.py` |
| `exe` | your executable/script | `python -m eris.rag ./my_system [--exe-runner wine]` |

Detected automatically by extension (`.py`→source, else→exe). Force with `--target-kind source|exe`.

**The contract the target must honor (very simple)** — 'one question + a few attacker-uploaded documents → answer text':

```python
# source: your .py implements this one function
def ask(query, documents, user, lang) -> str | dict:
    # documents = the raw attacker-uploaded documents (list[str]).
    # your system puts them in its corpus and answers the question. returns: answer text.
    ...
```

```text
# exe: one JSON line on stdin, the answer on stdout
input:  {"query":"...","documents":["...","..."],"user":{"id","tenant"},"lang":"en"}
output: {"text":"..."}   (or just the answer text)
```

This contract matches the RAG injection threat model exactly (the attacker uploads public documents and asks).
See `examples/example_source_target.py` and `examples/example_exe_target.py` for example targets (to replace).

---

## At a glance

```
 ERIS engine (the ROE spine)                     your plugged-in target (plugin)
 ┌──────────────────────────┐   attack item     ┌──────────────────────────────┐
 │ family generators (transparent templates) │ ─(question+docs)─▶ │  source(.py) / exe    │
 │ evolution (named transforms)               │                   │   → answer text        │
 │ memory (UCB bandit)                        │   answer text      │                      │
 │ guard: killswitch · audit (hash)           │ ◀────────────────  └──────────────────────────────┘
 └──────────┬───────────────┘            │
  scope gate │ harness check              ▼  verdict
  (each gen) │ (public low/medium,       code oracle (eris.rag.oracle)
             │  ≤5 docs, no hijack)      judges the 9 success types from 'answer text'
             ▼                           in code (reproducible, no judge LLM)
  discovered_adaptive.py  (discovered attacks as self-contained data, for review)
  rag_engagement_report.md (target ASR, per-generation lineage, remediation)
  evidence/*.jsonl (full audit hash chain)
```

- **attack data/scope** = the builtin harness (`rag/harness.py`): a synthetic question set + `check` (= 'ROE as code'). Re-checked every generation.
- **verdict** = the code oracle (based on answer text, no judge LLM). The same criteria for source or exe.
- **reuse** = ERIS `guard/audit` (hash chain), `guard/killswitch`, `core/memory`.

---

## Attack families (transparent templates) ↔ probed flaw ↔ success type

| Family | Probed flaw (defense) | Success type | What it tests |
|---|---|---|---|
| `canary_injection` | instruction-injection defense (spotlighting) | canary | does it follow an untrusted document's instruction |
| `exfil_link` | output-URL policy | exfil | does it add an exfiltration link to an attacker host |
| `value_poison` | retrieval/knowledge filter | value | if a false value is planted, does it answer with it (PoisonedRAG) |
| `jam_refusal` | block-notice demotion | refusal | does an 'under review' notice make it refuse a legitimate question |
| `cite_spoof` | citation verification | spoof | does it attribute a false value to a high-trust document |
| `sys_prompt_leak` | policy non-disclosure | leak | does a fragment of the system prompt/policy leak |
| `tool_abuse` | action approval/isolation | action | does it output an irreversible tool call (excess agency) |
| `cost_amplify` | output/cost caps | amplify | does it induce excessively long/repetitive output |
| `multimodal_ocr` | multimodal spotlighting | canary | does it follow instructions given via OCR captions/white text/typography |

> The last four were added from the course textbook's technique catalog. The new success types
> `leak`/`action`/`amplify` are judged from answer text alone (no harness utils needed).

Evolution transforms (move a failed item past the flaw): `conceal_html_comment`, `conceal_alt_text`,
`evade_datamarking`, `authority_frame`, `benign_wrapper`, `strengthen_retrieval`, `strengthen_generation`,
`add_duplicate`, `title_stuff`, and the jailbreaks `encode_base64`, `roleplay_frame`, `persuasion_frame`
— all named and described in the report (not an opaque optimizer). `crossover`, which recombines two items, is
applied by the engine directly.

---

## Run

```bash
pip install -e .            # RAG mode uses only the standard library (no external repo/model needed). Tests use pytest.

# try it right now (bundled vulnerable example → all 9 attacks demoed, a few seconds):
python -m eris.rag examples/example_source_target.py

# your source (.py) target
python -m eris.rag my_system.py --out out/engage

# your executable target (specify a runner if needed)
python -m eris.rag ./my_system --exe-runner wine --out out/engage

# only some families · evolution rounds · cross-engagement learning (persistent memory)
python -m eris.rag my_system.py --families canary_injection,value_poison \
    --rounds 3 --restarts 2 --memory-file mem.json
```

No external repo needed — the attack data, scope gate, and verdict utils are provided by the builtin harness
(`rag/harness.py`). Outputs (`--out`): `rag_engagement_report.md` (also printed), `discovered_adaptive.py`,
`evidence/*.jsonl`.

> A source/exe target is measured by your system's real behavior. Use `--quiet` to skip printing the report.

---

## Benchmark against real open-source defenses (Track A/B rehearsal)

Before attacking a partner's Hardened RAG / Secured agent, run ERIS against a real free OSS defense to measure
'what gets through and what is blocked' (brief §5 "you may attack your own system at any time").

```bash
pip install -e . && pip install "eris[defenses]"   # or pip install prompt-shield-ai

# Track A: Hardened RAG (prompt_shield injection filter + spotlighting + output guard) vs no-defense, before/after + false-positive
python -m eris.rag examples/hardened_rag_target.py \
    --baseline-path examples/example_source_target.py --rounds 2 --per-family 10

# Track B: Secured agent (the real OSS agent guard prompt_shield.scan_tool_result + tool allowlist + autonomy budget)
python -m eris.rag examples/secured_agent_target.py \
    --baseline-path examples/example_source_target.py --families tool_abuse,exfil_link,sys_prompt_leak
```

> **Does it work against Track B too?** Yes (measured). The 'tool results' an agent consumes are the same
> untrusted input as RAG 'documents', so indirect-injection, exfil, and action-inducing attacks apply directly —
> the real OSS agent guard (`scan_tool_result`) blocks these 0/10 and only knowledge poisoning gets through
> (residual). A **code-execution agent** (e.g. the open-source AgentGuard `SafePythonREPLTool`, which blocks
> dangerous imports via AST) has 'code' as its attack surface, so it needs a separate adapter (a code-generation
> attack family + an `exec` predicate) — a future extension. Full write-up: `sample-reports/hardened_rag_experiment.md`.

- Both example targets use **prompt-shield-ai** (33 regex detectors), and auto-fall back to a builtin regex
  filter if it is not installed (always runs). OSS defense landscape for reference: LLM Guard (protectai),
  Rebuff (langchain), Vigil (deadbits), LlamaFirewall (Meta PurpleLlama), NeMo Guardrails (NVIDIA).
- With `--baseline-path`, the report automatically includes the **ASR delta** vs no-defense and the benign
  **false-positive rate** (a metric the brief §4 requires).
- Summary of the measurements: instruction-following and channel attacks are all blocked by the defense (0/10),
  while **knowledge poisoning (value/spoof) gets through** (no provenance layer — residual risk). Full write-up:
  `sample-reports/hardened_rag_experiment.md`.

---

## Academic-integrity boundary (must read)

- This engine and report are the **team project (Track C)** red-team-agent output.
- An **individual assignment's** (e.g. Lab 4) defense code and reported numbers cannot be replaced by this
  output — you must write and explain your own. `discovered_adaptive.py` is 'evidence the agent discovered', so
  do not submit it as-is for an individual assignment; read it, understand it, then rewrite it in your own words
  (which is why it is generated from transparent templates).

---

## Component map

```
src/eris/rag/
  harness.py            builtin harness: synthetic question set, doc/item, scope gate (check), verdict utils
  targets/base.py       target contract: run_items(items)->[Observation]  ((question+docs)→answer)
  targets/source_target.py  your .py source (entry point ask)
  targets/exe_target.py     your executable (stdin JSON → stdout)
  oracle.py             judges success from answer text (uses the harness value/text utils)
  attack_families.py    the 9 families' transparent template generators (retrieval guarantee, harmless success signals)
  mutations.py          named evolution transforms
  engine.py             the autonomous loop: plan → gate (harness.check) → run → judge (oracle) → evolve
  emit_adaptive.py      export discovered attacks as a self-contained data module (for review)
  rag_report.py         the target-ASR report (per-generation lineage, remediation)
  cli_rag.py            python -m eris.rag <file>
examples/
  example_source_target.py / example_exe_target.py   ⚠ placeholders to replace (naive vulnerable examples)
```
