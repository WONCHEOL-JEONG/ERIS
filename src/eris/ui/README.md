# ERIS console (local web UI)

A local web console to **run engagements and view their results**. Instead of the terminal,
you drop in a target file in the browser, run the attacks, then read the ASR, the before/after
no-defense comparison, the false-positive rate, the evidence chain, and the per-family mutation
lineage — all on one page.

Built with the standard library (`http.server`) and vanilla JS only — no framework, no CDN —
and binds to `127.0.0.1` by default (local only, not for public exposure).

## Run
```bash
pip install -e .                 # from the repo root
python -m eris.ui      # or: eris-ui
# → opens http://127.0.0.1:8765
```

Options: `--host`, `--port` (default 8765), `--runs-dir` (engagement output folder, default `out/`),
`--no-browser` (do not open the browser).

## What you do on the page
- **New engagement**: enter the attack target (a `.py` source or an executable). Optionally, under
  **Advanced**, add a *no-defense version* (the same program with its defenses removed), choose the
  attack types (all 9 by default), and set rounds / tries-each / restarts. Then **Run**.
- **Results**: per-family target ASR (plus the no-defense comparison when provided), a breached/blocked
  summary, the defense's **false-positive** rate (benign questions over-refused), an **evidence-chain**
  badge, and the per-family **mutation lineage** (ASR by generation).
- **Recent engagements**: click a past engagement (`out/*/`) to re-open it.

Benchmark example: attack target `examples/hardened_rag_target.py` (defended) + no-defense version
`examples/example_source_target.py` → you immediately see the asymmetry where instruction/channel
attacks are blocked 0/10 while knowledge poisoning (value/spoof) gets through.

## Layout (separation of concerns)
```
ui/
  __main__.py   entry point for python -m eris.ui (arg parsing)
  server.py     ConsoleServer + routing handler + serve()
  store.py      EngagementStore — list/read out/*/rag_engagement.json (read-only)
  runner.py     run_engagement — validate input, then run the CLI as a subprocess
  static/       index.html · app.css · app.js (vanilla, no CDN)
```

How it works: the UI does not reimplement the attack logic. **Run** launches
`python -m eris.rag …` as a subprocess (no shell, argument list), then reads the
`rag_engagement.json` the CLI wrote and renders it — so it always matches the CLI and engine.

## Security notes
- Binds `127.0.0.1` by default. Do not expose it (it runs local files by path as the attack target).
- Engagement ids are folder names only (path-traversal blocked), the request body is capped at 64 KiB,
  and all input (file existence, families, number ranges) is validated. No telemetry.
