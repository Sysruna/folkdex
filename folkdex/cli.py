# SPDX-License-Identifier: Apache-2.0
"""CLI entrypoint for Sysruna/folkdex."""
from __future__ import annotations

import argparse
import os

from folkdex.db import FolkdexStore
from folkdex.server import run_server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="folkdex", description="Sysruna folkdex local-first identity & kinship MCP server")
    sub = parser.add_subparsers(dest="cmd", required=True)

    srv = sub.add_parser("serve", help="Run HTTP/1.1 + Stateless MCP 2026-07-28 server")
    srv.add_argument("--host", default=os.environ.get("FOLKDEX_HOST", "127.0.0.1"))
    srv.add_argument("--port", type=int, default=int(os.environ.get("FOLKDEX_PORT", "8807")))
    srv.add_argument("--db", default=os.environ.get("FOLKDEX_DB_PATH", "./folkdex.sqlite3"))

    ver = sub.add_parser("verify-chain", help="Verify HMAC-SHA256 audit receipt chain")
    ver.add_argument("--db", required=True)

    args = parser.parse_args(argv)
    if args.cmd == "serve":
        run_server(host=args.host, port=args.port, db_path=args.db)
        return 0
    if args.cmd == "verify-chain":
        st = FolkdexStore(db_path=args.db)
        try:
            ok, cnt, msg = st.verify_audit_chain()
            print(f"chain_ok={ok} receipts={cnt} detail={msg}")
            return 0 if ok else 1
        finally:
            st.close()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
