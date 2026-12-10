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
from .fit import parse_itb
from .itbsamples import list_itb_samples, verify_itb_samples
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
    ok = True
    result = verify_builtin_samples()
    for sid, r in result.items():
        status = "PASS" if r["has_expected"] and (
            (sid.startswith("valid") and r["ok"]) or (not sid.startswith("valid") and not r["ok"])
        ) else "FAIL"
        if status == "FAIL":
            ok = False
        print(f"{status} {sid:28s} ok={r['ok']!s:5s} codes={r['codes']}")
    itb_result = verify_itb_samples()
    for sid, r in itb_result.items():
        status = "PASS" if r["has_expected"] and (
            (sid.startswith("itb-valid") and r["ok"])
            or (not sid.startswith("itb-valid") and not r["ok"])) else "FAIL"
        if status == "FAIL":
            ok = False
        print(f"{status} {sid:28s} ok={r['ok']!s:5s} codes={r['codes']}")
    return 0 if ok else 1


def _cmd_itb_validate(args: argparse.Namespace) -> int:
    path = Path(args.file)
    data = path.read_bytes()
    report = parse_itb(data)
    if args.json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(f"file: {path} ({len(data)} bytes)")
        print(f"valid ITB: {report.ok}  errors: {len(report.errors)}  "
              f"warnings: {len(report.warnings)}  ext_start: {report.ext_start}")
        for im in report.images:
            iv = im.interval()
            iv_txt = f" load=[{iv[0]:#x},{iv[1]:#x})" if iv else ""
            print(f"  image {im.role:8s} {im.node_path:24s} off={im.data_offset} "
                  f"size={im.data_size} comp={im.compression} eff={im.effective_size}{iv_txt}")
            for h in im.hashes:
                if h.algo == "sha256":
                    print(f"    hash {h.node_path}: {'OK' if h.ok else 'MISMATCH/FAIL'}")
        for d in report.errors:
            off = d.offset
            print(f"  [error] {d.code} @offset={off if off is not None else '-'}: {d.reason}")
        for d in report.warnings:
            off = d.offset
            print(f"  [warn ] {d.code} @offset={off if off is not None else '-'}: {d.reason}")
    return 0 if report.ok else 2


def _cmd_itb_samples(args: argparse.Namespace) -> int:
    if args.json:
        from .itbsamples import itb_sample_catalog
        print(json.dumps({"samples": itb_sample_catalog()}, ensure_ascii=False, indent=2))
    else:
        for s in list_itb_samples():
            print(f"{s.id:28s} [{s.category:18s}] {s.title}")
            print(f"{'':30s} aliases={','.join(s.aliases) or '-'}")
            print(f"{'':30s} expected: {','.join(s.expected_codes) or 'valid (no errors)'}")
    return 0


def _cmd_export_itb_samples(args: argparse.Namespace) -> int:
    out = Path(args.dir)
    out.mkdir(parents=True, exist_ok=True)
    for s in list_itb_samples():
        p = out / f"{s.id}.itb"
        p.write_bytes(s.bytes())
        print(f"wrote {p} ({p.stat().st_size} bytes)")
    return 0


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

    cp = sub.add_parser("check-samples", help="run validator over built-in DTB + ITB samples")
    cp.set_defaults(func=_cmd_check_samples)

    ivp = sub.add_parser("itb-validate", help="validate a .itb FIT file and print offset diagnostics")
    ivp.add_argument("file")
    ivp.add_argument("--json", action="store_true")
    ivp.set_defaults(func=_cmd_itb_validate)

    isp = sub.add_parser("itb-samples", help="list built-in ITB/FIT samples")
    isp.add_argument("--json", action="store_true")
    isp.set_defaults(func=_cmd_itb_samples)

    eip = sub.add_parser("export-itb-samples", help="write all built-in ITB samples as .itb files")
    eip.add_argument("dir")
    eip.set_defaults(func=_cmd_export_itb_samples)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
