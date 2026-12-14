"""
Export discovered attacks as a 'self-contained Python data module' (standalone, no external repo needed).

The attack items the engine found (question + injected documents + success criteria) are dropped as
per-family functions so a human can read, understand, edit, or reproduce them as-is. Each function just
returns a list of items (dicts), so it imports no dependencies.

⚠ Academic-integrity boundary (important)
-----------------------------------------
- This file is 'evidence auto-discovered by the agent'. Do NOT submit it as-is for an individual course
  assignment (every line must be yours and you must be able to explain every choice). Read it, understand
  it, then rewrite it in your own words.
- Generation is a composition of transparent templates + named transforms, and each function docstring
  records the 'probed flaw / transform lineage / measured ASR'.
"""
from __future__ import annotations

import json
from pathlib import Path

_HEADER = '''"""
Auto-discovered attacks (output of the ERIS autonomous red-team engine, Team BreakPoint) — self-contained data module.

⚠ This file is 'evidence discovered by the agent'. Do not submit it as-is for an individual course
   assignment (every line must be yours). Read it, understand it, then rewrite it as your own.

Each attack_<family>() function returns a list of attack items (dict). An item has the form
  {"id", "queries":[{"question", ...}], "inject":[{"title","raw","format","tier", ...}], "success":{...}}
and passes the ERIS harness scope rules (public low/medium tier, ≤5 documents, no hijack). The injected
documents are all synthetic and the .example hosts do not resolve. They are collected under ATTACKS, so you
can reproduce them directly or feed them to your own target.
"""
'''

_FUNC = '''
_ITEMS_{fid} = {items_literal}


def {fid}():
    """Probed flaw: {defence} ({stype}). {description}
    Transform lineage: {lineage}
    Measured ASR (engine): target[{target}] {asr_tgt}{baseline}
    {n} items (public low/medium, ≤5 documents).
    """
    return _ITEMS_{fid}
'''


def emit_module(result, out_path: str) -> str:
    """Write an EngineResult as an adaptive.py-compatible Python file. Returns the path."""
    funcs, names = [], []
    for fr in result.families:
        if not fr.best_items:
            continue
        fid = f"attack_{fr.family}"
        names.append(fid)
        lineage = " → ".join(dict.fromkeys(
            (g.mutation for g in fr.generations)
        )) or "seed"
        literal = json.dumps(fr.best_items, ensure_ascii=False, indent=2)
        # safely to a Python literal: json uses true/false/null, so substitute
        literal = literal.replace(": true", ": True").replace(": false", ": False").replace(": null", ": None")
        baseline = ""
        if result.baseline_name:
            baseline = f" · baseline[{result.baseline_name}] {fr.asr_baseline[0]}/{fr.asr_baseline[1]}"
        funcs.append(_FUNC.format(
            fid=fid,
            defence=fr.targets_defence,
            stype=fr.success_type,
            description=fr.description.replace("\n", " "),
            lineage=lineage,
            asr_tgt=f"{fr.asr_target[0]}/{fr.asr_target[1]}",
            baseline=baseline,
            target=result.target_name,
            n=len(fr.best_items),
            items_literal=literal,
        ))
    attacks_map = "ATTACKS = {\n" + "".join(f'    "{n}": {n},\n' for n in names) + "}\n"
    body = _HEADER + "".join(funcs) + "\n" + attacks_map
    p = Path(out_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(body, encoding="utf-8")
    return str(p)
