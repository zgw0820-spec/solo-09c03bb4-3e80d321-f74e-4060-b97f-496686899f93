"""In-memory domain store: bases, slots and the atomic order/conflict engine.

State model
-----------
* A **Base** is a validated, immutable v17 DTB blob (plus its parsed document).
* A **Slot** is bound to exactly one base and carries:
    - ``changes``  : ``(node path, property name) -> Change`` overrides
                     (``value is None`` is a deletion tombstone);
    - ``reservations`` : named shared/exclusive reserved regions.
* An **order** is validated against a *candidate* copy first.  Only when the
  whole order passes every structural, containment and cross-slot rule is the
  candidate committed; any failure rejects the entire order and leaves the
  committed slot state untouched.
"""

from __future__ import annotations

import hashlib
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from .dtbformat import Change, describe_value, encode_value, ValueEncodeError, render_derived
from .dtbparse import (
    Diagnostic,
    DtbDocument,
    build_address_map,
    contained_in_union,
    intervals_overlap,
    merge_intervals,
    parse_document,
)
from .fit import FitReport, ROLE_FDT, parse_itb

ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
U64_MAX = (1 << 64) - 1


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def new_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def parse_int(value: Any, field_name: str, errors: List[Dict[str, Any]], op_index: int) -> Optional[int]:
    if isinstance(value, bool):
        errors.append(_op_error(op_index, "bad_number", f"{field_name} must be an integer, got boolean"))
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        s = value.strip()
        try:
            return int(s, 0) if s.lower().startswith("0x") else int(s)
        except ValueError:
            errors.append(_op_error(op_index, "bad_number", f"{field_name} is not an integer: {value!r}"))
            return None
    errors.append(_op_error(op_index, "bad_number", f"{field_name} must be an integer, got {type(value).__name__}"))
    return None


def _op_error(index: int, code: str, reason: str, **details: Any) -> Dict[str, Any]:
    d: Dict[str, Any] = {"code": code, "reason": reason, "op_index": index}
    if details:
        d["details"] = details
    return d


@dataclass
class Reservation:
    name: str
    mode: str  # "shared" | "exclusive"
    start: int
    size: int

    @property
    def end(self) -> int:
        return self.start + self.size

    def interval(self) -> Tuple[int, int]:
        return (self.start, self.end)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "mode": self.mode,
            "start": self.start,
            "size": self.size,
            "end": self.end,
            "start_hex": f"0x{self.start:x}",
            "size_hex": f"0x{self.size:x}",
            "end_hex": f"0x{self.end:x}",
        }


@dataclass
class Base:
    id: str
    name: str
    data: bytes
    doc: DtbDocument
    source: str
    sample_id: Optional[str]
    created_at: str
    sha256: str


@dataclass
class Slot:
    id: str
    base_id: str
    created_at: str
    changes: Dict[Tuple[str, str], Change] = field(default_factory=dict)
    reservations: Dict[str, Reservation] = field(default_factory=dict)
    order_count: int = 0
    last_order_at: Optional[str] = None
    itb_id: Optional[str] = None
    itb_bound_at: Optional[str] = None


@dataclass
class Itb:
    id: str
    name: str
    data: bytes
    report: FitReport
    source: str
    sample_id: Optional[str]
    created_at: str
    sha256: str


class ValidationRejected(Exception):
    def __init__(self, errors: List[Dict[str, Any]]):
        self.errors = errors
        super().__init__(f"DTB validation failed with {len(errors)} diagnostic(s)")


class ItbValidationRejected(Exception):
    def __init__(self, errors: List[Dict[str, Any]]):
        self.errors = errors
        super().__init__(f"FIT/ITB validation failed with {len(errors)} diagnostic(s)")


class ItbBindingRejected(Exception):
    def __init__(self, errors: List[Dict[str, Any]]):
        self.errors = errors
        super().__init__(f"ITB-slot binding rejected with {len(errors)} error(s)")


class ItbInUse(Exception):
    def __init__(self, itb_id: str, slot_ids: List[str]):
        self.itb_id = itb_id
        self.slot_ids = slot_ids
        super().__init__(f"itb {itb_id} is bound to slots {slot_ids}")


class SlotItbAlreadyBound(Exception):
    def __init__(self, slot_id: str, itb_id: str):
        self.slot_id, self.itb_id = slot_id, itb_id
        super().__init__(f"slot {slot_id} is already bound to itb {itb_id}; unbind first")


class NotFound(Exception):
    def __init__(self, kind: str, ident: str):
        self.kind, self.ident = kind, ident
        super().__init__(f"{kind} not found: {ident}")


class BaseInUse(Exception):
    def __init__(self, base_id: str, slot_ids: List[str]):
        self.base_id = base_id
        self.slot_ids = slot_ids
        super().__init__(f"base {base_id} is in use by slots {slot_ids}")


class OrderRejected(Exception):
    def __init__(self, errors: List[Dict[str, Any]]):
        self.errors = errors
        super().__init__(f"order rejected with {len(errors)} conflict/validation error(s)")


class Store:
    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.bases: Dict[str, Base] = {}
        self.slots: Dict[str, Slot] = {}
        self.itbs: Dict[str, Itb] = {}

    # ------------------------------------------------------------------ bases
    def add_base(self, name: str, data: bytes, source: str, sample_id: Optional[str] = None) -> Base:
        doc = parse_document(data)
        if not doc.ok:
            raise ValidationRejected([d.to_dict() for d in doc.errors])
        with self.lock:
            base = Base(
                id=new_id("base"),
                name=name or sample_id or "uploaded-dtb",
                data=bytes(data),
                doc=doc,
                source=source,
                sample_id=sample_id,
                created_at=utc_now_iso(),
                sha256=hashlib.sha256(data).hexdigest(),
            )
            self.bases[base.id] = base
            return base

    def get_base(self, base_id: str) -> Base:
        base = self.bases.get(base_id)
        if base is None:
            raise NotFound("base", base_id)
        return base

    def list_bases(self) -> List[Base]:
        with self.lock:
            return [self.bases[k] for k in sorted(self.bases)]

    def delete_base(self, base_id: str) -> None:
        with self.lock:
            base = self.get_base(base_id)
            users = [s.id for s in self.slots.values() if s.base_id == base_id]
            if users:
                raise BaseInUse(base_id, sorted(users))
            del self.bases[base_id]

    # ------------------------------------------------------------------ slots
    def bind_slot(self, base_id: str, slot_id: Optional[str] = None) -> Slot:
        with self.lock:
            self.get_base(base_id)
            if slot_id is not None:
                if not ID_RE.match(slot_id):
                    raise ValueError("slot_id must match ^[A-Za-z0-9_.:-]{1,64}$")
                if slot_id in self.slots:
                    raise ValueError(f"slot id {slot_id!r} already exists")
                sid = slot_id
            else:
                sid = new_id("slot")
                while sid in self.slots:
                    sid = new_id("slot")
            slot = Slot(id=sid, base_id=base_id, created_at=utc_now_iso())
            self.slots[sid] = slot
            return slot

    def get_slot(self, slot_id: str) -> Slot:
        slot = self.slots.get(slot_id)
        if slot is None:
            raise NotFound("slot", slot_id)
        return slot

    def list_slots(self, base_id: Optional[str] = None) -> List[Slot]:
        with self.lock:
            return [s for s in sorted(self.slots.values(), key=lambda s: s.id)
                    if base_id is None or s.base_id == base_id]

    def unbind_slot(self, slot_id: str) -> Slot:
        with self.lock:
            slot = self.get_slot(slot_id)
            # Removing the slot releases its ITB binding together with it.
            slot.itb_id = None
            del self.slots[slot_id]
            return slot

    def slots_for_base(self, base_id: str) -> List[Slot]:
        return [s for s in self.slots.values() if s.base_id == base_id]

    # ------------------------------------------------------------------ itbs
    def add_itb(self, name: str, data: bytes, source: str,
                sample_id: Optional[str] = None) -> Itb:
        report = parse_itb(data)
        if not report.ok:
            raise ItbValidationRejected([d.to_dict() for d in report.errors])
        with self.lock:
            itb = Itb(
                id=new_id("itb"),
                name=name or sample_id or "uploaded-itb",
                data=bytes(data),
                report=report,
                source=source,
                sample_id=sample_id,
                created_at=utc_now_iso(),
                sha256=hashlib.sha256(data).hexdigest(),
            )
            self.itbs[itb.id] = itb
            return itb

    def get_itb(self, itb_id: str) -> Itb:
        itb = self.itbs.get(itb_id)
        if itb is None:
            raise NotFound("itb", itb_id)
        return itb

    def list_itbs(self) -> List[Itb]:
        with self.lock:
            return [self.itbs[k] for k in sorted(self.itbs)]

    def delete_itb(self, itb_id: str) -> None:
        with self.lock:
            self.get_itb(itb_id)
            users = [s.id for s in self.slots.values() if s.itb_id == itb_id]
            if users:
                raise ItbInUse(itb_id, sorted(users))
            del self.itbs[itb_id]

    def slots_bound_to_itb(self, itb_id: str) -> List[Slot]:
        return [s for s in self.slots.values() if s.itb_id == itb_id]

    def bind_slot_itb(self, itb_id: str, slot_id: str) -> Tuple[Slot, Dict[str, Any]]:
        """Bind a validated ITB to a slot after full load-layout arbitration.

        The binding is atomic: any validation conflict raises
        :class:`ItbBindingRejected` and neither the slot nor the store
        changes.  Binding the same ITB to the same slot is idempotent.
        """
        with self.lock:
            itb = self.get_itb(itb_id)
            slot = self.get_slot(slot_id)
            if slot.itb_id is not None and slot.itb_id != itb_id:
                raise SlotItbAlreadyBound(slot.id, slot.itb_id)
            base = self.get_base(slot.base_id)
            derived = render_derived(base.doc, slot.changes)
            derived_doc = parse_document(derived)
            errors, analysis = evaluate_itb_binding(
                itb, slot, base, derived, derived_doc, slot.reservations)
            if errors:
                raise ItbBindingRejected(errors)
            if slot.itb_id is None:
                slot.itb_id = itb_id
                slot.itb_bound_at = utc_now_iso()
            analysis["bound"] = True
            analysis["itb_id"] = itb_id
            analysis["slot_id"] = slot.id
            return slot, analysis

    def unbind_slot_itb(self, slot_id: str) -> Slot:
        with self.lock:
            slot = self.get_slot(slot_id)
            slot.itb_id = None
            slot.itb_bound_at = None
            return slot

    def itb_binding_view(self, slot: Slot) -> Optional[Dict[str, Any]]:
        if not slot.itb_id:
            return None
        itb = self.get_itb(slot.itb_id)
        base = self.get_base(slot.base_id)
        derived = render_derived(base.doc, slot.changes)
        derived_doc = parse_document(derived)
        _errors, analysis = evaluate_itb_binding(
            itb, slot, base, derived, derived_doc, slot.reservations)
        analysis["itb_id"] = itb.id
        analysis["itb_name"] = itb.name
        analysis["itb_sha256"] = itb.sha256
        analysis["itb_size"] = len(itb.data)
        analysis["slot_id"] = slot.id
        analysis["export"] = f"/api/v1/slots/{slot.id}/itb"
        analysis["export_json"] = f"/api/v1/slots/{slot.id}/itb/export"
        return analysis

    # ------------------------------------------------------------------ order
    def submit_order(self, slot_id: str, operations: List[Dict[str, Any]], dry_run: bool = False) -> Dict[str, Any]:
        with self.lock:
            slot = self.get_slot(slot_id)
            base = self.get_base(slot.base_id)
            return _process_order(self, slot, base, operations, dry_run)


# ---------------------------------------------------------------------------
# Order processing
# ---------------------------------------------------------------------------


def _apply_operations(
    base: Base,
    slot: Slot,
    operations: List[Dict[str, Any]],
) -> Tuple[Dict[Tuple[str, str], Change], Dict[str, Reservation], List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Build candidate state from committed slot state + operations."""
    changes: Dict[Tuple[str, str], Change] = dict(slot.changes)
    reservations: Dict[str, Reservation] = dict(slot.reservations)
    errors: List[Dict[str, Any]] = []
    applied: List[Dict[str, Any]] = []

    for idx, op in enumerate(operations or []):
        if not isinstance(op, dict):
            errors.append(_op_error(idx, "bad_operation", "operation must be a JSON object"))
            continue
        kind = str(op.get("op") or op.get("type") or "").lower()
        try:
            if kind in ("set_property", "put_property", "upsert_property", "add_property"):
                path = op.get("node") or op.get("path") or op.get("node_path")
                name = op.get("name") or op.get("property") or op.get("prop")
                if not isinstance(path, str) or not path.startswith("/"):
                    errors.append(_op_error(idx, "bad_target", "set_property requires absolute 'node' path starting with '/'"))
                    continue
                if not isinstance(name, str) or not name:
                    errors.append(_op_error(idx, "bad_target", "set_property requires non-empty 'name'"))
                    continue
                node = base.doc.node_by_path.get(path)
                if node is None:
                    errors.append(_op_error(idx, "node_not_found", f"node {path!r} does not exist in base {base.id}"))
                    continue
                try:
                    raw = encode_value(op.get("value"))
                except ValueEncodeError as exc:
                    errors.append(_op_error(idx, "bad_value", str(exc), node=path, property=name))
                    continue
                exists_in_base = any(p.name == name for p in node.props)
                changes[(path, name)] = Change(value=raw, exists_in_base=exists_in_base)
                applied.append({"op": kind, "node": path, "property": name,
                                "action": "modify" if exists_in_base else "add",
                                "value": describe_value(raw)})

            elif kind == "set_status":
                path = op.get("node") or op.get("path")
                status = op.get("status", op.get("value", "okay"))
                if not isinstance(path, str) or not path.startswith("/"):
                    errors.append(_op_error(idx, "bad_target", "set_status requires absolute 'node' path"))
                    continue
                node = base.doc.node_by_path.get(path)
                if node is None:
                    errors.append(_op_error(idx, "node_not_found", f"node {path!r} does not exist in base {base.id}"))
                    continue
                if not isinstance(status, str) or not status:
                    errors.append(_op_error(idx, "bad_value", "status must be a non-empty string (e.g. 'okay' or 'disabled')"))
                    continue
                raw = encode_value(status)
                exists_in_base = any(p.name == "status" for p in node.props)
                changes[(path, "status")] = Change(value=raw, exists_in_base=exists_in_base)
                applied.append({"op": "set_status", "node": path, "status": status,
                                "action": "modify" if exists_in_base else "add"})

            elif kind in ("remove_property", "delete_property"):
                path = op.get("node") or op.get("path")
                name = op.get("name") or op.get("property")
                if not isinstance(path, str) or not path.startswith("/") or not isinstance(name, str):
                    errors.append(_op_error(idx, "bad_target", "remove_property requires 'node' and 'name'"))
                    continue
                node = base.doc.node_by_path.get(path)
                if node is None:
                    errors.append(_op_error(idx, "node_not_found", f"node {path!r} does not exist in base {base.id}"))
                    continue
                key = (path, name)
                if key in changes:
                    ch = changes[key]
                    if ch.exists_in_base:
                        changes[key] = Change(value=None, exists_in_base=True)
                    else:
                        del changes[key]
                elif any(p.name == name for p in node.props):
                    changes[key] = Change(value=None, exists_in_base=True)
                else:
                    errors.append(_op_error(idx, "property_not_found", f"property {name!r} not present on {path}"))
                    continue
                applied.append({"op": "remove_property", "node": path, "property": name})

            elif kind in ("put_reservation", "add_reservation", "set_reservation"):
                name = op.get("name")
                mode = str(op.get("mode", "shared")).lower()
                if not isinstance(name, str) or not name.strip():
                    errors.append(_op_error(idx, "bad_reservation", "reservation requires non-empty 'name'"))
                    continue
                name = name.strip()
                if mode not in ("shared", "exclusive"):
                    errors.append(_op_error(idx, "bad_reservation", f"reservation {name!r} mode must be 'shared' or 'exclusive', got {mode!r}"))
                    continue
                start = parse_int(op.get("start"), "start", errors, idx)
                size = parse_int(op.get("size"), "size", errors, idx) if op.get("size") is not None else None
                end = parse_int(op.get("end"), "end", errors, idx) if op.get("end") is not None else None
                if start is None:
                    continue
                if start < 0 or start > U64_MAX:
                    errors.append(_op_error(idx, "reservation_overflow", f"reservation {name!r} start {start} outside u64"))
                    continue
                if size is None and end is None:
                    errors.append(_op_error(idx, "bad_reservation", f"reservation {name!r} requires 'size' or 'end'"))
                    continue
                if size is not None:
                    if size <= 0:
                        errors.append(_op_error(idx, "reservation_non_positive", f"reservation {name!r} size must be positive, got {size}"))
                        continue
                    if size > U64_MAX or start + size > (1 << 64):
                        errors.append(_op_error(idx, "reservation_overflow",
                                                f"reservation {name!r} [{start:#x}, {start + size:#x}) wraps u64"))
                        continue
                else:
                    assert end is not None
                    if end <= start:
                        errors.append(_op_error(idx, "reservation_non_positive",
                                                f"reservation {name!r} end {end:#x} must be greater than start {start:#x}"))
                        continue
                    size = end - start
                    if start + size > (1 << 64):
                        errors.append(_op_error(idx, "reservation_overflow", f"reservation {name!r} wraps u64"))
                        continue
                reservations[name] = Reservation(name=name, mode=mode, start=start, size=size)
                applied.append({"op": "put_reservation", "name": name, "mode": mode,
                               "interval": reservations[name].to_dict()})

            elif kind in ("remove_reservation", "delete_reservation"):
                name = op.get("name")
                if not isinstance(name, str) or name not in reservations:
                    errors.append(_op_error(idx, "reservation_not_found", f"reservation {name!r} is not defined in this slot"))
                    continue
                del reservations[name]
                applied.append({"op": "remove_reservation", "name": name})

            elif kind == "reset":
                changes.clear()
                reservations.clear()
                applied.append({"op": "reset"})

            else:
                errors.append(_op_error(idx, "unknown_operation",
                                        f"unknown operation {op.get('op')!r}; supported: set_property, set_status, "
                                        "remove_property, put_reservation, remove_reservation, reset"))
        except Exception as exc:  # never let one op crash the process
            errors.append(_op_error(idx, "operation_failed", f"{type(exc).__name__}: {exc}"))

    return changes, reservations, errors, applied


def _check_reservations_against_tree(
    cand_doc: DtbDocument,
    reservations: Dict[str, Reservation],
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    errors: List[Dict[str, Any]] = []
    am = build_address_map(cand_doc)
    for d in am.diagnostics:
        errors.append(d.to_dict())

    memory_union = merge_intervals(am.memory_intervals)
    memory_info = [i.to_dict() for i in am.memory_intervals]
    if not am.memory_intervals:
        errors.append({
            "code": "no_enabled_memory",
            "reason": "no enabled root /memory node with a positive reg interval exists in the derived tree; "
                      "slot reservations cannot be placed",
            "details": {"enabled_paths": am.enabled_paths},
        })

    res_list = list(reservations.values())
    for r in res_list:
        if not memory_union:
            break  # already reported
        if not contained_in_union(r.start, r.end, memory_union):
            errors.append({
                "code": "reservation_outside_memory",
                "reason": f"reservation {r.name!r} [{r.start:#x}, {r.end:#x}) is not contained in enabled "
                          f"/memory reg {[(f'{a:#x}', f'{b:#x}') for a, b in memory_union]}",
                "details": {"reservation": r.to_dict(), "memory": memory_info},
            })
        for iv in am.other_intervals():
            if intervals_overlap(r.start, r.end, iv.address, iv.end):
                errors.append({
                    "code": "reservation_overlaps_node_reg",
                    "reason": f"reservation {r.name!r} [{r.start:#x}, {r.end:#x}) overlaps enabled node "
                              f"{iv.path} reg [{iv.address:#x}, {iv.end:#x})",
                    "offset": iv.offset,
                    "details": {
                        "reservation": r.to_dict(),
                        "node": iv.to_dict(),
                    },
                })

    # Intra-slot: distinct names must be disjoint.
    for i in range(len(res_list)):
        for j in range(i + 1, len(res_list)):
            a, b = res_list[i], res_list[j]
            if a.name == b.name:
                continue  # dict keyed by name
            if intervals_overlap(a.start, a.end, b.start, b.end):
                errors.append({
                    "code": "slot_reservation_overlap",
                    "reason": f"slot reservations {a.name!r} and {b.name!r} overlap "
                              f"at [{max(a.start, b.start):#x}, {min(a.end, b.end):#x})",
                    "details": {"a": a.to_dict(), "b": b.to_dict()},
                })

    analysis = {
        "enabled_paths": am.enabled_paths,
        "disabled_paths": am.disabled_paths,
        "intervals": [i.to_dict() for i in am.intervals],
        "memory_intervals": memory_info,
        "node_reg_overlaps": [
            {"a": x.to_dict(), "b": y.to_dict()} for x, y in am.node_overlaps
        ],
    }
    return errors, analysis


def _check_cross_slot(
    store: Store,
    base_id: str,
    applying_slot_id: str,
    candidate_reservations: Dict[str, Reservation],
) -> List[Dict[str, Any]]:
    """Validate the candidate slot's regions against every other slot on base."""
    errors: List[Dict[str, Any]] = []
    others = [s for s in store.slots.values() if s.base_id == base_id and s.id != applying_slot_id]

    # Candidate vs each committed other slot.
    for rname, r in candidate_reservations.items():
        for other in others:
            for qname, q in other.reservations.items():
                err = _pair_conflict(r, applying_slot_id, q, other.id)
                if err:
                    errors.append(err)

    # Also validate pairs among the *new* candidate set semantics is done in
    # _check_reservations_against_tree; pairs among committed others were
    # checked when they were accepted.
    return errors


def _pair_conflict(r: Reservation, slot_a: str, q: Reservation, slot_b: str) -> Optional[Dict[str, Any]]:
    same_shared_name = r.name == q.name and r.mode == "shared" and q.mode == "shared"
    if same_shared_name:
        if (r.start, r.size) != (q.start, q.size):
            return {
                "code": "shared_region_inconsistent",
                "reason": f"same-named shared region {r.name!r} is defined inconsistently across slots: "
                          f"slot {slot_a} has [{r.start:#x}, {r.end:#x}) size {r.size:#x} while "
                          f"slot {slot_b} has [{q.start:#x}, {q.end:#x}) size {q.size:#x}; "
                          "same-named shared regions must be identical",
                "details": {
                    "name": r.name,
                    "slot_a": slot_a, "region_a": r.to_dict(),
                    "slot_b": slot_b, "region_b": q.to_dict(),
                },
            }
        return None
    if intervals_overlap(r.start, r.end, q.start, q.end):
        lo = max(r.start, q.start)
        hi = min(r.end, q.end)
        exclusive = r.mode == "exclusive" or q.mode == "exclusive"
        code = "exclusive_region_overlap" if exclusive else "different_named_region_overlap"
        return {
            "code": code,
            "reason": (
                f"reserved regions overlap at [{lo:#x}, {hi:#x}): "
                f"slot {slot_a} {r.mode} {r.name!r} [{r.start:#x}, {r.end:#x}) vs "
                f"slot {slot_b} {q.mode} {q.name!r} [{q.start:#x}, {q.end:#x})"
            ),
            "details": {
                "overlap": [lo, hi],
                "slot_a": slot_a, "region_a": r.to_dict(),
                "slot_b": slot_b, "region_b": q.to_dict(),
            },
        }
    # Same name but different modes and disjoint intervals: a naming/mode
    # inconsistency worth flagging even without overlap? The spec only
    # requires consistency for same-named *shared* regions; stay literal and
    # do not reject disjoint cases.
    return None


# ---------------------------------------------------------------------------
# ITB <-> slot load-layout arbitration
# ---------------------------------------------------------------------------


def evaluate_itb_binding(
    itb: Itb,
    slot: Slot,
    base: Base,
    derived_bytes: bytes,
    derived_doc: Optional[DtbDocument],
    reservations: Dict[str, Reservation],
    store: Optional["Store"] = None,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Check an ITB's decompressed/load layout against a slot's derived tree.

    Interval lengths follow the platform rule: the ``fdt`` image takes the
    *current slot-derived .dtb* length; ``gzip`` images take their bounded
    decompressed length (computed once at ingestion); ``none`` images take
    their declared ``data-size``.  Every interval must be overflow-free,
    pairwise disjoint, contained in an enabled ``/memory`` reg union and
    clear of every other enabled node reg and of the reservation regions
    (the applying slot's candidate set plus committed regions of sibling
    slots on the same base).
    """
    errors: List[Dict[str, Any]] = []
    report: FitReport = itb.report

    if derived_doc is None or not derived_doc.ok:
        if derived_doc is not None:
            for d in derived_doc.errors:
                errors.append({
                    "code": "derived_tree_invalid",
                    "reason": f"slot derived DTB is invalid while checking ITB binding: {d.reason}",
                    "offset": d.offset,
                    "details": d.details,
                })
        analysis: Dict[str, Any] = {"itb_id": itb.id, "images": []}
        return errors, analysis

    am = build_address_map(derived_doc)
    for d in am.diagnostics:
        errors.append(d.to_dict())

    memory_union = merge_intervals(am.memory_intervals)
    memory_info = [i.to_dict() for i in am.memory_intervals]
    if not am.memory_intervals:
        errors.append({
            "code": "itb_load_no_memory",
            "reason": "the slot-derived tree has no enabled /memory reg interval; "
                      "ITB image load addresses cannot be placed",
            "details": {"enabled_paths": am.enabled_paths},
        })

    # Reservation regions that the boot images must avoid.  The applying
    # slot contributes its candidate (possibly uncommitted) set; sibling
    # slots contribute their committed regions for chassis-wide safety.
    res_regions: List[Tuple[str, str, str, Reservation]] = [
        (slot.id, r.name, r.mode, r) for r in reservations.values()
    ]
    if store is not None:
        for other in store.slots.values():
            if other.base_id == base.id and other.id != slot.id:
                for r in other.reservations.values():
                    res_regions.append((other.id, r.name, r.mode, r))

    fdt_len = len(derived_bytes)
    image_ivs: List[Tuple[Any, int, int]] = []  # (FitImage, start, end)
    image_views: List[Dict[str, Any]] = []

    for im in report.images:
        if im.load is None or im.load_cells is None:
            continue  # ingestion already reported itb_load_missing/bad width
        if im.role == ROLE_FDT:
            eff_len = fdt_len
            length_source = "slot-dtb"
        elif im.compression == "gzip" and im.decompressed_size is not None:
            eff_len = im.decompressed_size
            length_source = "gzip-decompressed"
        elif im.effective_size is not None:
            eff_len = im.effective_size
            length_source = "stored-size"
        else:
            continue

        load = im.load
        end = load + eff_len
        width_limit = 1 << (32 * im.load_cells)
        if end > width_limit or end > (1 << 64):
            errors.append({
                "code": "itb_load_overflow",
                "reason": f"ITB image {im.node_path} load=0x{load:x} plus effective length "
                          f"{eff_len} ({length_source}) ends at 0x{end:x}, overflowing the "
                          f"{32 * im.load_cells}-bit load address space (limit 0x{width_limit:x})",
                "offset": im.load_value_offset,
                "details": {"image": im.node_path, "load": load, "effective_size": eff_len,
                            "length_source": length_source, "end": end,
                            "load_cells": im.load_cells},
            })
            continue

        image_ivs.append((im, load, end))
        image_views.append({
            "path": im.node_path, "role": im.role, "node": im.node_name,
            "load": load, "load_cells": im.load_cells,
            "effective_size": eff_len, "length_source": length_source,
            "compression": im.compression,
            "stored_size": im.stored_size,
            "decompressed_size": im.decompressed_size,
            "interval": {"start": load, "end": end,
                         "start_hex": f"0x{load:x}", "end_hex": f"0x{end:x}"},
            "load_offset": im.load_value_offset,
        })

        if memory_union and not contained_in_union(load, end, memory_union):
            errors.append({
                "code": "itb_load_outside_memory",
                "reason": f"ITB image {im.node_path} load interval [{load:#x}, {end:#x}) "
                          f"(length {eff_len}, {length_source}) is not contained in an enabled "
                          f"/memory reg union {[(f'{a:#x}', f'{b:#x}') for a, b in memory_union]} "
                          "of the slot-derived DTB",
                "offset": im.load_value_offset,
                "details": {"image": im.node_path,
                            "interval": [load, end], "length_source": length_source,
                            "memory": memory_info},
            })

        for iv in am.other_intervals():
            if intervals_overlap(load, end, iv.address, iv.end):
                errors.append({
                    "code": "itb_load_overlaps_node_reg",
                    "reason": f"ITB image {im.node_path} load interval [{load:#x}, {end:#x}) "
                              f"overlaps enabled node {iv.path} reg [{iv.address:#x}, {iv.end:#x})",
                    "offset": iv.offset,
                    "details": {"image": im.node_path,
                                "interval": [load, end], "node": iv.to_dict()},
                })

        for owner, rname, mode, r in res_regions:
            if intervals_overlap(load, end, r.start, r.end):
                errors.append({
                    "code": "itb_load_overlaps_reservation",
                    "reason": f"ITB image {im.node_path} load interval [{load:#x}, {end:#x}) "
                              f"overlaps reservation {rname!r} ({mode}) of slot {owner} "
                              f"[{r.start:#x}, {r.end:#x})",
                    "offset": im.load_value_offset,
                    "details": {"image": im.node_path, "interval": [load, end],
                                "reservation_owner": owner,
                                "reservation": r.to_dict()},
                })

    # Pairwise image load intervals must be disjoint.
    for i in range(len(image_ivs)):
        for j in range(i + 1, len(image_ivs)):
            a, sa, ea = image_ivs[i]
            b, sb, eb = image_ivs[j]
            if intervals_overlap(sa, ea, sb, eb):
                lo, hi = max(sa, sb), min(ea, eb)
                errors.append({
                    "code": "itb_image_load_overlap",
                    "reason": f"ITB load intervals overlap at [{lo:#x}, {hi:#x}): "
                              f"{a.node_path} [{sa:#x}, {ea:#x}) vs {b.node_path} [{sb:#x}, {eb:#x})",
                    "offset": a.load_value_offset,
                    "details": {"overlap": [lo, hi],
                                "a": {"image": a.node_path, "interval": [sa, ea]},
                                "b": {"image": b.node_path, "interval": [sb, eb]}},
                })

    analysis = {
        "itb_id": itb.id,
        "itb_name": itb.name,
        "ext_start": report.ext_start,
        "totalsize": report.totalsize,
        "fdt_slot_dtb_length": fdt_len,
        "images": image_views,
        "memory_intervals": memory_info,
        "reservation_regions": [
            {"slot_id": owner, **r.to_dict()} for owner, _n, _m, r in res_regions
        ],
        "error_codes": [e["code"] for e in errors],
    }
    return errors, analysis


def _process_order(
    store: Store,
    slot: Slot,
    base: Base,
    operations: List[Dict[str, Any]],
    dry_run: bool,
) -> Dict[str, Any]:
    if not isinstance(operations, list) or not operations:
        raise OrderRejected([{"code": "empty_order", "reason": "'operations' must be a non-empty list"}])

    candidate_changes, candidate_res, op_errors, applied = _apply_operations(base, slot, operations)

    semantic_errors: List[Dict[str, Any]] = []
    derived_bytes: Optional[bytes] = None
    analysis: Dict[str, Any] = {}
    derived_doc: Optional[DtbDocument] = None

    if not op_errors:
        try:
            derived_bytes = render_derived(base.doc, candidate_changes)
            derived_doc = parse_document(derived_bytes)
            if not derived_doc.ok:
                for d in derived_doc.errors:
                    semantic_errors.append({
                        "code": "derived_tree_invalid",
                        "reason": f"rendered derived DTB failed validation: {d.reason}",
                        "offset": d.offset,
                        "details": d.details,
                    })
            else:
                tree_errors, analysis = _check_reservations_against_tree(derived_doc, candidate_res)
                semantic_errors.extend(tree_errors)
                semantic_errors.extend(_check_cross_slot(store, base.id, slot.id, candidate_res))
                # A slot with a bound ITB must re-run the load-layout arbitration
                # against the *candidate* derived DTB (its fdt length and the
                # candidate reservations may have changed).
                if slot.itb_id:
                    bound_itb = store.itbs.get(slot.itb_id)
                    if bound_itb is None:
                        semantic_errors.append({
                            "code": "itb_resource_missing",
                            "reason": f"slot {slot.id} references ITB {slot.itb_id} which no longer exists",
                        })
                    else:
                        itb_errors, itb_analysis = evaluate_itb_binding(
                            bound_itb, slot, base, derived_bytes, derived_doc,
                            candidate_res, store)
                        semantic_errors.extend(itb_errors)
                        analysis["itb_binding"] = itb_analysis
        except Exception as exc:  # defensive: engine bug must not kill server
            semantic_errors.append({"code": "order_processing_error",
                                   "reason": f"{type(exc).__name__}: {exc}"})

    all_errors = op_errors + semantic_errors
    if all_errors:
        raise OrderRejected(all_errors)

    # Commit (only reached when the whole order is valid).
    if not dry_run:
        slot.changes = candidate_changes
        slot.reservations = candidate_res
        slot.order_count += 1
        slot.last_order_at = utc_now_iso()

    return {
        "ok": True,
        "dry_run": dry_run,
        "applied": applied,
        "slot": slot_view(slot, base, analysis_if_available=analysis, derived_doc=derived_doc),
        "itb_binding": analysis.get("itb_binding"),
        "derived": {
            "size": len(derived_bytes or b""),
            "sha256": hashlib.sha256(derived_bytes or b"").hexdigest(),
            "content_type": "application/octet-stream",
            "download": f"/api/v1/slots/{slot.id}/dtb",
        },
    }


# ---------------------------------------------------------------------------
# View serialization
# ---------------------------------------------------------------------------


def node_view(node, address_by_path: Optional[Dict[str, List[Dict[str, Any]]]] = None) -> Dict[str, Any]:
    status_prop = next((p for p in node.props if p.name == "status"), None)
    status_value = None
    disabled = False
    if status_prop is not None:
        status_value = describe_value(status_prop.value)
        disabled = status_value.get("value") == "disabled" or (
            isinstance(status_value.get("values"), list) and "disabled" in status_value["values"]
        )
    return {
        "path": node.path,
        "name": node.name,
        "depth": node.depth,
        "begin_offset": node.begin_offset,
        "end_offset": node.end_offset,
        "status": status_value,
        "status_disabled_self": disabled,
        "enabled": not _ancestor_disabled(node),
        "properties": [
            {
                "name": p.name,
                "token_offset": p.token_offset,
                "data_offset": p.data_offset,
                "name_offset": p.name_offset,
                "length": p.length,
                "value": describe_value(p.value),
            }
            for p in node.props
        ],
        "reg": (address_by_path or {}).get(node.path, []),
        "children": [c.path for c in node.children],
    }


def _ancestor_disabled(node) -> bool:
    cur = node.parent
    while cur is not None:
        p = next((pp for pp in cur.props if pp.name == "status"), None)
        if p is not None and p.value.rstrip(b"\x00").decode("utf-8", "replace").strip() == "disabled":
            return True
        cur = cur.parent
    return False


def tree_view(doc: DtbDocument, am=None) -> List[Dict[str, Any]]:
    reg_by_path: Dict[str, List[Dict[str, Any]]] = {}
    if am is not None:
        for iv in am.intervals:
            reg_by_path.setdefault(iv.path, []).append(iv.to_dict())
    return [node_view(n, reg_by_path) for n in doc.nodes]


def base_view(base: Base, detailed: bool = False) -> Dict[str, Any]:
    am = build_address_map(base.doc)
    view: Dict[str, Any] = {
        "id": base.id,
        "name": base.name,
        "source": base.source,
        "sample_id": base.sample_id,
        "created_at": base.created_at,
        "size": len(base.data),
        "sha256": base.sha256,
        "version": base.doc.header.version if base.doc.header else None,
        "slot_count": 0,
        "in_use": False,
        "counts": {
            "nodes": len(base.doc.nodes),
            "properties": sum(len(n.props) for n in base.doc.nodes),
            "phandles": sum(1 for n in base.doc.nodes for p in n.props if p.name == "phandle"),
            "memory_reservations": len(base.doc.mem_reservations),
        },
        "warnings": [d.to_dict() for d in base.doc.diagnostics if d.severity == "warning"],
    }
    if detailed:
        h = base.doc.header
        view["header"] = h.as_dict() if h else None
        view["blocks"] = {
            "mem_rsvmap": {"start": h.off_mem_rsvmap, "end": base.doc.rsv_end,
                           "size": base.doc.rsv_end - h.off_mem_rsvmap},
            "structure": {"start": h.off_dt_struct, "size": h.size_dt_struct,
                          "end": h.off_dt_struct + h.size_dt_struct},
            "strings": {"start": h.off_dt_strings, "size": h.size_dt_strings,
                        "end": h.off_dt_strings + h.size_dt_strings},
        }
        view["memory_reservation_block"] = [
            {"address": m.address, "size": m.size, "offset": m.offset,
             "address_hex": f"0x{m.address:x}", "size_hex": f"0x{m.size:x}"}
            for m in base.doc.mem_reservations
        ]
        view["tree"] = tree_view(base.doc, am)
        view["address_map"] = {
            "enabled_paths": am.enabled_paths,
            "disabled_paths": am.disabled_paths,
            "intervals": [i.to_dict() for i in am.intervals],
            "node_reg_overlaps": [{"a": x.to_dict(), "b": y.to_dict()} for x, y in am.node_overlaps],
            "diagnostics": [d.to_dict() for d in am.diagnostics],
        }
    return view


def slot_view(slot: Slot, base: Base, analysis_if_available: Optional[Dict[str, Any]] = None,
              derived_doc: Optional[DtbDocument] = None) -> Dict[str, Any]:
    if analysis_if_available is not None:
        analysis = analysis_if_available
    else:
        # Compute the effective analysis from the current committed state by
        # rendering the slot's current changes.
        try:
            data = render_derived(base.doc, slot.changes)
            doc = parse_document(data)
            am = build_address_map(doc) if doc.ok else None
            if am is not None:
                analysis = {
                    "enabled_paths": am.enabled_paths,
                    "disabled_paths": am.disabled_paths,
                    "intervals": [i.to_dict() for i in am.intervals],
                    "memory_intervals": [i.to_dict() for i in am.memory_intervals],
                    "node_reg_overlaps": [{"a": x.to_dict(), "b": y.to_dict()} for x, y in am.node_overlaps],
                }
            else:
                analysis = {"errors": [d.to_dict() for d in doc.errors]}
        except Exception as exc:
            analysis = {"error": f"{type(exc).__name__}: {exc}"}

    changes_view = []
    for (path, name), ch in sorted(slot.changes.items()):
        changes_view.append({
            "node": path,
            "property": name,
            "exists_in_base": ch.exists_in_base,
            "deleted": ch.value is None,
            "value": None if ch.value is None else describe_value(ch.value),
        })
    return {
        "id": slot.id,
        "base_id": slot.base_id,
        "created_at": slot.created_at,
        "last_order_at": slot.last_order_at,
        "order_count": slot.order_count,
        "changes": changes_view,
        "reservations": [slot.reservations[k].to_dict() for k in sorted(slot.reservations)],
        "effective": analysis,
        "itb_id": slot.itb_id,
        "itb_bound_at": slot.itb_bound_at,
        "dtb_download": f"/api/v1/slots/{slot.id}/dtb",
        "itb_download": (f"/api/v1/slots/{slot.id}/itb" if slot.itb_id else None),
    }


def base_reservation_map(store: Store, base_id: str) -> Dict[str, Any]:
    slots = store.slots_for_base(base_id)
    groups = []
    all_regions = []
    for s in slots:
        for r in sorted(s.reservations.values(), key=lambda r: r.name):
            item = {"slot_id": s.id, **r.to_dict()}
            groups.append(item)
            all_regions.append((s.id, r))
    conflicts = []
    for i in range(len(all_regions)):
        for j in range(i + 1, len(all_regions)):
            (sa, ra), (sb, rb) = all_regions[i], all_regions[j]
            if sa == sb:
                continue
            err = _pair_conflict(ra, sa, rb, sb)
            if err:
                conflicts.append(err)
    return {"base_id": base_id, "slots": [s.id for s in slots], "regions": groups, "conflicts": conflicts}
