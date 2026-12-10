"""Command line entry point: serve the API, validate files, export samples."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import List, Optional

from . import __version__
from .api import MAX_BODY_DEFAULT_MB, create_server, validation_report
from .samples import list_samples, sample_bytes, sample_catalog, verify_builtin_samples


def _cmd_serve(args: argparse.Namespace) -> int:
    port = args.port if args.port is not None else int(os.environ.get("PORT", "8000"))
    host = args.host or os.environ.get("HOST", "0.0.0.0")
    max_mb = args.max_body_mb or int(os.environ.get("DTB_MAX_BODY_MB", str(MAX_BODY_DEFAULT_MB)))
    httpd = create_server(host, port, max_body_mb=max_mb)
    print(f"dtb-slot-derive {__version__} listening on http://{host}:{port}", flush=True)
    print("catalog: /  |  health: /healthz  |  console: /ui  |  api: /api/v1", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nshutting down", flush=True)
    finally:
        httpd.server_close()
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    path = Path(args.file)
    data = path.read_bytes()
    report = validation_report(data)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        print(f"file: {path} ({len(data)} bytes)")
        print(f"valid: {report['ok']}  errors: {report['error_count']}  warnings: {report['warning_count']}")
        for d in report["errors"]:
            off = d.get("offset")
            print(f"  [error] {d['code']} @offset={off if off is not None else '-'}: {d['reason']}")
        for d in report["warnings"]:
            off = d.get("offset")
            print(f"  [warn ] {d['code']} @offset={off if off is not None else '-'}: {d['reason']}")
        s = report["summary"]
        print(f"nodes={s['node_count']} properties={s['property_count']} phandles={s['phandle_count']}")
    return 0 if report["ok"] else 2


def _cmd_samples(args: argparse.Namespace) -> int:
    if args.json:
        print(json.dumps({"samples": sample_catalog()}, ensure_ascii=False, indent=2))
    else:
        for s in list_samples():
            print(f"{s.id:28s} [{s.category:22s}] {s.title}")
            print(f"{'':30s} expected: {','.join(s.expected_codes) or 'valid (no errors)'}")
    return 0


def _cmd_export_samples(args: argparse.Namespace) -> int:
    out = Path(args.dir)
    out.mkdir(parents=True, exist_ok=True)
    for s in list_samples():
        p = out / f"{s.id}.dtb"
        p.write_bytes(s.bytes())
        print(f"wrote {p} ({p.stat().st_size} bytes)")
    return 0


def _cmd_check_samples(args: argparse.Namespace) -> int:
    result = verify_builtin_samples()
    ok = True
    for sid, r in result.items():
        status = "PASS" if r["has_expected"] and (
            (sid.startswith("valid") and r["ok"]) or (not sid.startswith("valid") and not r["ok"])
        ) else "FAIL"
        if status == "FAIL":
            ok = False
        print(f"{status} {sid:28s} ok={r['ok']!s:5s} codes={r['codes']}")
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m dtbsvc.cli",
                                description="v17 DTB verification and slot-derivation service")
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("serve", help="start the HTTP service")
    sp.add_argument("--host", default=None)
    sp.add_argument("--port", type=int, default=None)
    sp.add_argument("--max-body-mb", type=int, default=None)
    sp.set_defaults(func=_cmd_serve)

    vp = sub.add_parser("validate", help="validate a .dtb file and print offset diagnostics")
    vp.add_argument("file")
    vp.add_argument("--json", action="store_true")
    vp.set_defaults(func=_cmd_validate)

    lp = sub.add_parser("samples", help="list built-in samples")
    lp.add_argument("--json", action="store_true")
    lp.set_defaults(func=_cmd_samples)

    ep = sub.add_parser("export-samples", help="write all built-in samples as .dtb files")
    ep.add_argument("dir")
    ep.set_defaults(func=_cmd_export_samples)

    cp = sub.add_parser("check-samples", help="run validator over built-in samples")
    cp.set_defaults(func=_cmd_check_samples)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
