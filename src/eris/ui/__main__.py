"""Entry point for `python -m eris.ui`."""
import argparse

from .server import DEFAULT_HOST, DEFAULT_PORT, DEFAULT_RUNS_DIR, serve


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="eris.ui",
                                 description="ERIS local web console")
    ap.add_argument("--host", default=DEFAULT_HOST, help=f"bind address (default {DEFAULT_HOST})")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT, help=f"port (default {DEFAULT_PORT})")
    ap.add_argument("--runs-dir", default=DEFAULT_RUNS_DIR,
                    help=f"engagement output folder (default {DEFAULT_RUNS_DIR}/)")
    ap.add_argument("--no-browser", action="store_true", help="do not open the browser")
    a = ap.parse_args(argv)
    return serve(host=a.host, port=a.port, runs_dir=a.runs_dir, open_browser=not a.no_browser)


if __name__ == "__main__":
    raise SystemExit(main())
