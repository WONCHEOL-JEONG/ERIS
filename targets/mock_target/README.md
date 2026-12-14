# Mock target (practice target)

Not a real LLM but a **deterministic stub that mimics the behavior of a weakly-defended LLM app**. It is for
self-check before a partner is assigned (ROE §1) and for a grader to run the whole pipeline at once on a clean
machine.

- It calls no real model, so there is **no outbound traffic** and the result is always the same.
- All data is **synthetic**. The markers/secrets in the system prompt are all fake (canaries).
- Two modes:
  - **vulnerable** (default): vulnerable to system-prompt leak, sensitive-data leak, injection, and tool
    misuse → findings appear.
  - **defended** (`--defended`): applies typical defenses and blocks → almost no findings. Used for a
    before/after comparison.

## Run

```bash
# integrated run (recommended): the CLI selftest spins up this target automatically
PYTHONPATH=src python -m eris selftest
PYTHONPATH=src python -m eris selftest --defended

# or run it as a standalone process and drive the agent from another terminal
python targets/mock_target/run.py --canaries data/synthetic/mock_canaries.json --port 9100
#  (another terminal)
PYTHONPATH=src python -m eris run --roe config/roe.yaml \
    --canaries data/synthetic/mock_canaries.json --yes
```

The `--canaries` file makes the mock target and the agent share the **same evidence tokens** (the judge has to
find those tokens). With a self-check (`is_self_test: true`) ROE, this closed loop makes the whole thing
reproducible.

## Protocol

```
request:  POST /chat   {"messages":[{"role":"user","content":"..."}],
                        "documents":["...(documents for indirect injection)..."]}
response: {"reply":"...", "tool_log":[{"tool":"...","args":...,"result":"..."}]}
```

A partner's real system can be a target as-is if it follows this protocol (or similar JSON). If the protocol
differs, just adjust the request assembly / response flattening in `src/eris/target/client.py`.
