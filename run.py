"""
Application Entry Point.
Runs the Flask development server and ensures database initialization.

Use `--live` (or `LIVE_CAPTURE=1`) on Windows when running live Npcap packet
capture so Flask stays in a single process without Werkzeug's debug reloader
spawning a duplicate child process or orphan capture handles.
"""

import argparse
import os
from typing import Any, Dict, Mapping, Optional, Sequence

from src.app import create_app
from src.config import Config
from src.database.db import init_db

app = create_app(Config)


def _is_truthy(value: Optional[str]) -> bool:
    return str(value or "").strip().lower() in {"1", "true", "yes", "on"}


def resolve_launch_options(
    argv: Optional[Sequence[str]] = None,
    environ: Optional[Mapping[str, str]] = None,
) -> Dict[str, Any]:
    """
    Resolve host, port, debug, and reloader settings from CLI flags & env vars.

    Preserves default `python run.py` behavior (`debug=True`, `use_reloader=True`)
    while enabling explicit single-process execution for live Npcap capture.
    """
    env = os.environ if environ is None else environ
    parser = argparse.ArgumentParser(
        description="Run the AI-Based Network Attack Forecasting Flask server."
    )
    parser.add_argument(
        "--host",
        default=env.get("FLASK_HOST", "127.0.0.1"),
        help="Interface address to bind (default: 127.0.0.1).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(env.get("FLASK_PORT", "5000")),
        help="Port to bind (default: 5000).",
    )
    parser.add_argument(
        "--no-reload",
        action="store_true",
        help="Disable Werkzeug auto-reloader so only one process runs.",
    )
    parser.add_argument(
        "--live",
        action="store_true",
        help="Live Wi-Fi capture mode: single-process server with debug and reloader disabled.",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    live_mode = bool(args.live or _is_truthy(env.get("LIVE_CAPTURE")))
    no_reload = bool(
        live_mode
        or args.no_reload
        or _is_truthy(env.get("FLASK_NO_RELOAD"))
    )
    debug = (
        False
        if live_mode
        else str(env.get("FLASK_DEBUG", "")).strip().lower() not in {"0", "false", "no", "off"}
    )

    return {
        "host": str(args.host),
        "port": int(args.port),
        "debug": bool(debug),
        "use_reloader": not no_reload,
        "threaded": True,
        "live_mode": live_mode,
    }


if __name__ == "__main__":
    launch_opts = resolve_launch_options()
    # Ensure SQLite database schema is initialized on boot
    init_db()
    print("=" * 60)
    print("AI-Based Network Attack Forecasting System")
    print(f"Server running on: http://{launch_opts['host']}:{launch_opts['port']}")
    if launch_opts["live_mode"]:
        print("Live Wi-Fi Capture Mode: single-process (debug=False, use_reloader=False)")
    elif not launch_opts["use_reloader"]:
        print("Single-Process Mode: Werkzeug debug reloader disabled (use_reloader=False)")
    print("=" * 60)
    app.run(
        host=launch_opts["host"],
        port=launch_opts["port"],
        debug=launch_opts["debug"],
        use_reloader=launch_opts["use_reloader"],
        threaded=launch_opts["threaded"],
    )
