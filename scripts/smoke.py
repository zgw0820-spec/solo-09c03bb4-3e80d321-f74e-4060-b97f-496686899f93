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

    # ---- ITB / FIT external package flow ----------------------------------
    st, samples = call("GET", "/itbs/samples")
    itb_ids = {s["id"] for s in samples.get("samples", [])}
    check("ITB sample catalog (valid + 5 bad categories)", st == 200 and {
        "itb-valid", "itb-bad-magic", "itb-bad-range-overlap", "itb-bad-hash",
        "itb-bad-compression", "itb-bad-truncated"} <= itb_ids, str(sorted(itb_ids)))

    for sid, code in (("itb-bad-magic", "bad_magic"),
                      ("itb-bad-range-overlap", "itb_region_overlap"),
                      ("itb-bad-hash", "itb_hash_mismatch"),
                      ("itb-bad-compression", "itb_compression_too_large"),
                      ("itb-bad-truncated", "itb_payload_truncated")):
        st, rep = call("GET", f"/itbs/samples/{sid}/report")
        codes = [e["code"] for e in rep.get("errors", [])]
        offsets = all(isinstance(e.get("offset"), int) for e in rep.get("errors", []))
        check(f"itb sample {sid} -> {code} with offset",
              st == 200 and code in codes and offsets, str(codes))

    st, r = call("POST", "/itbs", {"itb_sample_id": "itb-valid", "name": "smoke-itb"})
    check("ingest valid itb", st == 201 and r.get("ok"), str(r)[:200])
    iid = r["itb"]["id"]

    st, r = call("POST", "/itbs", {"itb_sample_id": "itb-bad-hash"})
    check("bad itb ingestion rejected (422, no store)",
          st == 422 and r.get("error", {}).get("code") == "itb_validation_failed"
          and "itb_hash_mismatch" in [e["code"] for e in r.get("errors", [])])

    check("bind smoke-itb-slot to chassis base",
          call("POST", f"/bases/{bid}/slots", {"slot_id": "smoke-itb-slot"})[0] == 201)
    st, r = call("POST", f"/itbs/{iid}/bindings", {"slot_id": "smoke-itb-slot"})
    check("bind itb to slot; load layout arbitrated clean",
          st == 201 and r.get("binding", {}).get("analysis", {}).get("error_codes") == [],
          str(r)[:300])

    st, itb = call("GET", "/slots/smoke-itb-slot/itb")
    check("export synthesized itb binary",
          st == 200 and isinstance(itb, bytes) and itb[:4] == bytes.fromhex("d00dfeed"),
          f"status={st}")
    st, rep = call("POST", "/itbs/validate", raw=itb, ctype="application/octet-stream")
    check("synthesized itb re-validates with all hashes",
          st == 200 and rep.get("ok") is True, str(rep)[:300])

    st, ex = call("GET", "/slots/smoke-itb-slot/itb/export")
    check("itb JSON export reports verified + matching size",
          st == 200 and ex.get("verified") is True and ex.get("size") == len(itb)
          and bool(ex.get("data_b64")), str(ex)[:200])

    st, r = call("POST", "/slots/smoke-itb-slot/orders",
                 {"operations": [{"op": "put_reservation", "name": "itb-fdt-guard",
                                   "mode": "shared", "start": 0x86000000, "size": 0x1000}]})
    check("order overlapping bound itb fdt load rejected atomically",
          st == 422 and "itb_load_overlaps_reservation" in [e["code"] for e in r.get("errors", [])],
          str(r)[:300])
    st, sr = call("GET", "/slots/smoke-itb-slot")
    check("rejected itb order left state unchanged",
          sr.get("slot", {}).get("order_count") == 0
          and not sr.get("slot", {}).get("reservations"), str(sr)[:200])

    st, r = call("DELETE", f"/itbs/{iid}")
    check("in-use itb deletion blocked (409 itb_in_use)",
          st == 409 and r.get("error", {}).get("code") == "itb_in_use", str(r)[:200])
    check("unbind itb from slot", call("DELETE", "/slots/smoke-itb-slot/itb")[0] == 200)
    check("itb deleted after unbind", call("DELETE", f"/itbs/{iid}")[0] == 200)
    check("unbind smoke-itb-slot (cascade releases)",
          call("DELETE", "/slots/smoke-itb-slot")[0] == 200)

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
