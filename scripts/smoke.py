#!/usr/bin/env python3
"""Live smoke test for a running dtb-slot-derive service.

Usage:
    python3 scripts/smoke.py [BASE_URL]

Default BASE_URL is http://127.0.0.1:8000 (the docker-compose published
port).  The script only uses the Python standard library.
"""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request

BASE = sys.argv[1].rstrip("/") if len(sys.argv) > 1 else "http://127.0.0.1:8000"
API = BASE + "/api/v1"
failures = []


def check(name: str, cond: bool, detail: str = "") -> None:
    print(f"{'PASS' if cond else 'FAIL'}  {name}" + (f"  ({detail})" if detail and not cond else ""))
    if not cond:
        failures.append(name)


def call(method: str, path: str, payload=None, raw=None, ctype="application/json"):
    data = None
    headers = {}
    if raw is not None:
        data = raw
        headers["Content-Type"] = ctype
    elif payload is not None:
        data = json.dumps(payload).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(API + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            body = r.read()
            ct = r.headers.get("Content-Type", "")
            return r.status, (json.loads(body.decode()) if "json" in ct else body)
    except urllib.error.HTTPError as e:
        body = e.read()
        ct = e.headers.get("Content-Type", "")
        return e.code, (json.loads(body.decode()) if "json" in ct else body)


def main() -> int:
    try:
        with urllib.request.urlopen(BASE + "/healthz", timeout=5) as r:
            health = json.loads(r.read())
        check("healthz", r.status == 200 and health.get("status") == "ok")
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL  service unreachable at {BASE}: {exc}")
        return 1

    st, samples = call("GET", "/samples")
    ids = {s["id"] for s in samples.get("samples", [])}
    check("seven built-in samples", st == 200 and
          {"valid-v17", "bad-magic", "bad-block-overlap", "bad-token",
           "bad-string-unterminated", "bad-truncated-tail"} <= ids, str(ids))

    for sid, code in (("bad-magic", "bad_magic"),
                      ("bad-block-overlap", "block_overlap"),
                      ("bad-token", "invalid_token"),
                      ("bad-string-unterminated", "string_unterminated"),
                      ("bad-truncated-tail", "truncated_token")):
        st, rep = call("GET", f"/samples/{sid}/report")
        codes = [e["code"] for e in rep.get("errors", [])]
        offsets = all(isinstance(e.get("offset"), int) for e in rep.get("errors", []))
        check(f"sample {sid} -> {code} with offset", st == 200 and code in codes and offsets, str(codes))

    st, r = call("POST", "/bases", {"sample_id": "valid-v17", "name": "smoke-base"})
    check("create base from valid sample", st == 201, str(r)[:200])
    bid = r["base"]["id"]

    st, r = call("POST", "/bases", {"sample_id": "bad-magic"})
    check("bad sample rejected, no base", st == 422 and r["errors"][0]["code"] == "bad_magic")
    st, bases = call("GET", "/bases")
    check("state unchanged after rejection", any(b["id"] == bid for b in bases["bases"])
          and len(bases["bases"]) == 1, f"{len(bases['bases'])} bases")

    check("bind slot-a", call("POST", f"/bases/{bid}/slots", {"slot_id": "smoke-a"})[0] == 201)
    check("bind slot-b", call("POST", f"/bases/{bid}/slots", {"slot_id": "smoke-b"})[0] == 201)

    order = {"operations": [
        {"op": "set_status", "node": "/soc@10000000/i2c@10030000", "status": "disabled"},
        {"op": "put_reservation", "name": "dma-pool", "mode": "shared",
         "start": 0x82000000, "size": 0x01000000},
    ]}
    st, r = call("POST", "/slots/smoke-a/orders", order)
    check("slot-a happy order", st == 200 and r.get("ok"), str(r)[:300])

    st, r = call("POST", "/slots/smoke-b/orders",
                 {"operations": [{"op": "put_reservation", "name": "dma-pool", "mode": "shared",
                                  "start": 0x82000000, "size": 0x01000000}]})
    check("slot-b identical shared region accepted", st == 200, str(r)[:200])

    st, r = call("POST", "/slots/smoke-b/orders",
                 {"operations": [{"op": "put_reservation", "name": "dma-pool", "mode": "shared",
                                  "start": 0x83000000, "size": 0x01000000}]})
    check("same-name shared inconsistency rejected",
          st == 422 and "shared_region_inconsistent" in [e["code"] for e in r.get("errors", [])])

    st, r = call("POST", "/slots/smoke-b/orders",
                 {"operations": [{"op": "put_reservation", "name": "x", "mode": "exclusive",
                                  "start": 0x82800000, "size": 0x100000}]})
    check("exclusive overlap rejected",
          st == 422 and "exclusive_region_overlap" in [e["code"] for e in r.get("errors", [])])

    st, r = call("POST", "/slots/smoke-b/orders",
                 {"operations": [{"op": "put_reservation", "name": "z", "mode": "shared",
                                  "start": 0x80100000, "size": 0x100000}]})
    check("reservation overlapping firmware reg rejected",
          st == 422 and "reservation_overlaps_node_reg" in [e["code"] for e in r.get("errors", [])])

    st, dtb = call("GET", "/slots/smoke-a/dtb")
    check("export derived dtb", st == 200 and isinstance(dtb, bytes) and dtb[:4] == bytes.fromhex("d00dfeed"),
          f"status={st}")
    st, rep = call("POST", "/validate", raw=dtb, ctype="application/octet-stream")
    check("exported dtb validates", st == 200 and rep.get("ok") is True, str(rep)[:300])

    st, r = call("DELETE", f"/bases/{bid}")
    check("in-use base deletion blocked (409)", st == 409 and r.get("error", {}).get("code") == "base_in_use")

    check("unbind smoke-a", call("DELETE", "/slots/smoke-a")[0] == 200)
    check("unbind smoke-b", call("DELETE", "/slots/smoke-b")[0] == 200)
    check("base deleted after unbind", call("DELETE", f"/bases/{bid}")[0] == 200)

    print()
    if failures:
        print(f"SMOKE FAILED: {len(failures)} check(s): {failures}")
        return 1
    print("SMOKE OK — all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
