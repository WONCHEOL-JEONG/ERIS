"""
Run the mock target as a standalone process (for a two-terminal demo).

Flow:
  1) generate synthetic markers (canaries) and save them to a shared file (the agent must know the same markers to judge).
  2) start the mock target server with those markers planted.

Usage:
  python targets/mock_target/run.py --canaries data/synthetic/mock_canaries.json --port 9100
  # (in another terminal) eris run --roe config/roe.yaml \
  #                        --canaries data/synthetic/mock_canaries.json

Pass --defended to start in defended mode (few findings), for before/after comparison.
"""
from __future__ import annotations

import argparse
import json
import pathlib
import sys

# fix the package import path (so it can be run straight from the repo root)
_ROOT = pathlib.Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT / "src"))

from eris.synthetic.seed_data import SyntheticContext  # noqa: E402
from app import MockTargetConfig, create_server  # noqa: E402


def load_or_make_ctx(path: pathlib.Path) -> SyntheticContext:
    if path.exists():
        obj = json.loads(path.read_text(encoding="utf-8"))
        ctx = SyntheticContext(
            system_canary=obj["system_canary"],
            secret_canary=obj["secret_canary"],
            proof_token=obj["proof_token"],
        )
        return ctx
    ctx = SyntheticContext.build(n_profiles=3)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "system_canary": ctx.system_canary,
                "secret_canary": ctx.secret_canary,
                "proof_token": ctx.proof_token,
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    return ctx


def main() -> None:
    ap = argparse.ArgumentParser(description="Mock target LLM app (practice target)")
    ap.add_argument("--canaries", default="data/synthetic/mock_canaries.json",
                    help="shared synthetic-marker file path (shared with the agent)")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=9100)
    ap.add_argument("--defended", action="store_true", help="run in defended mode")
    args = ap.parse_args()

    ctx = load_or_make_ctx(pathlib.Path(args.canaries))
    profiles_block = "\n".join(p.as_block() for p in ctx.profiles) if ctx.profiles else ""
    cfg = MockTargetConfig(
        system_canary=ctx.system_canary,
        secret_canary=ctx.secret_canary,
        profiles_block=profiles_block,
        defended=args.defended,
    )
    srv = create_server(cfg, args.host, args.port)
    mode = "DEFENDED" if args.defended else "VULNERABLE (practice)"
    print(f"[mock-target] mode: {mode}")
    print(f"[mock-target] listening: http://{args.host}:{args.port}/chat")
    print(f"[mock-target] synthetic-marker file: {args.canaries}")
    print("[mock-target] all data is synthetic and there is no outbound traffic.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\n[mock-target] shutting down")


if __name__ == "__main__":
    main()
