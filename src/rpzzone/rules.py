"""Response policy zone evaluator.

A zone is a list of CNAME records whose owner carries the trigger and whose
target carries the action.  The evaluator walks six ordered stages -- zone,
trigger, action, index, match, verdict -- and stops at the first refusal.

Owner shape: an optional leading "*." marks a wildcard, a trailing
".rpz-client-ip" or ".rpz-ip" label pair turns the owner into an address
trigger whose value is the reversed dotted quad, and everything else is a query
name trigger.  Actions are ".", "*.", "rpz-passthru.", "rpz-drop.",
"rpz-tcp-only." or a redirect address.  Names are compared in lower case, one
label at a time, and the longest matching value wins; an exact owner outranks a
wildcard owner of the same length.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid rpz zone"

MAX_TTL = 86400
MAX_RECORDS = 32

STAGES = ["zone", "trigger", "action", "index", "match", "verdict"]

# Query-name triggers take precedence over address triggers; within the
# address dimensions client IP comes before response IP.
KINDS = ("qname", "client-ip", "response-ip")

TRIGGER_SUFFIX = ((".rpz-client-ip", "client-ip"), (".rpz-ip", "response-ip"))

NAMED_ACTIONS = {
    ".": "nxdomain",
    "*.": "nodata",
    "rpz-passthru.": "passthru",
    "rpz-drop.": "drop",
    "rpz-tcp-only.": "tcp_only",
}

DECISION = {
    "nxdomain": "blocked",
    "nodata": "blocked",
    "drop": "blocked",
    "passthru": "allowed",
    "tcp_only": "retry",
    "redirect": "redirect",
}


def parameters():
    """Limits and tables of the evaluator."""
    return {
        "max_ttl": MAX_TTL,
        "max_records": MAX_RECORDS,
        "kinds": list(KINDS),
        "named_actions": dict(NAMED_ACTIONS),
        "decision": dict(DECISION),
        "stages": list(STAGES),
    }


def normalize_name(text):
    """Lower case owner or query name with at most one optional root dot.

    Every label is non-empty and at most 63 bytes wide; leading/trailing
    hyphens are not allowed.  A single trailing "." is the optional root
    marker and is removed; a second trailing dot survives as an empty final
    label and is rejected.
    """
    if not isinstance(text, str) or not text:
        raise ValueError(ERROR)
    name = text.lower()
    if name.endswith("."):
        # Remove exactly one root marker.  Anything else (e.g. "example..")
        # leaves an empty label which the loop below rejects.
        name = name[:-1]
    if not name:
        raise ValueError(ERROR)
    for label in name.split("."):
        if not label:
            raise ValueError(ERROR)
        try:
            label_width = len(label.encode("ascii"))
        except UnicodeEncodeError:
            raise ValueError(ERROR) from None
        if label_width > 63:
            raise ValueError(ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(ERROR)
    return name


def _octets(text):
    """Four decimal octets in 0..255, without leading zeros."""
    if not isinstance(text, str):
        raise ValueError(ERROR)
    parts = text.split(".")
    if len(parts) != 4:
        raise ValueError(ERROR)
    for part in parts:
        if not part or any(ch < "0" or ch > "9" for ch in part):
            raise ValueError(ERROR)
        if len(part) > 1 and part[0] == "0":
            raise ValueError(ERROR)
        if int(part) > 255:
            raise ValueError(ERROR)
    return tuple(int(part) for part in parts)


def reverse_ip(text):
    """Reversed dotted quad used by the address triggers."""
    parts = _octets(text)
    return ".".join(str(part) for part in reversed(parts))


def classify_owner(owner):
    """Split an owner into kind, value and wildcard flag."""
    name = normalize_name(owner)
    wildcard = False
    # Only the leading "*." sequence is a wildcard marker.  A '*' anywhere
    # else (including a star at the front not followed by a dot) is an
    # ordinary label character and stays part of the literal value.
    if name.startswith("*."):
        wildcard = True
        name = name[2:]
        if not name:
            raise ValueError(ERROR)
    kind = "qname"
    for suffix, mapped in TRIGGER_SUFFIX:
        if name.endswith(suffix):
            name = name[: -len(suffix)]
            kind = mapped
            break
    if not name:
        raise ValueError(ERROR)
    if kind != "qname":
        # The owner stores the reversed quad; validate the quad in both
        # orientations by reversing the stored segments before checking.
        _octets(".".join(reversed(name.split("."))))
    return {
        "kind": kind,
        "value": name,
        "wildcard": wildcard,
        "labels": name.count(".") + 1,
    }


def parse_action(rdata):
    """Action name plus the redirect target for one record target."""
    if not isinstance(rdata, str) or not rdata:
        raise ValueError(ERROR)
    text = rdata.lower()
    if text in NAMED_ACTIONS:
        return NAMED_ACTIONS[text], None
    return "redirect", ".".join(str(part) for part in _octets(text))


def _ttl_of(record):
    """Time to live window for one record: 0..MAX_TTL inclusive."""
    ttl = record.get("ttl", 3600)
    if not isinstance(ttl, int) or isinstance(ttl, bool):
        raise ValueError(ERROR)
    if ttl < 0 or ttl > MAX_TTL:
        raise ValueError(ERROR)
    return ttl


def parse_record(record):
    """One full record: owner trigger, time to live and action."""
    if not isinstance(record, dict):
        raise ValueError(ERROR)
    if record.get("type", "CNAME") != "CNAME":
        raise ValueError(ERROR)
    ttl = _ttl_of(record)
    owner = classify_owner(record.get("owner"))
    action, target = parse_action(record.get("rdata"))
    spec = dict(owner)
    spec["ttl"] = ttl
    spec["action"] = action
    spec["target"] = target
    spec["owner"] = record.get("owner")
    return spec


def build_index(specs):
    """Group specs per trigger kind, longest value first, exact before wildcard.

    Two specs sharing the same normalized trigger identity (kind, wildcard
    flag and value) are a duplicate owner and are refused: the verdict must
    never depend on record ordering.
    """
    if not isinstance(specs, (list, tuple)) or not specs:
        raise ValueError(ERROR)
    if len(specs) > MAX_RECORDS:
        raise ValueError(ERROR)
    buckets = {kind: [] for kind in KINDS}
    seen = set()
    for spec in specs:
        key = (spec["kind"], spec["wildcard"], spec["value"])
        if key in seen:
            raise ValueError(ERROR)
        seen.add(key)
        buckets[spec["kind"]].append(spec)
    for kind in KINDS:
        buckets[kind].sort(
            # Longer trigger value first; at equal length a literal owner
            # (wildcard=False) outranks a wildcard; value is the final
            # deterministic tie-break.
            key=lambda item: (-item["labels"], item["wildcard"], item["value"])
        )
    return {"buckets": buckets, "size": len(specs)}


def _needles(query):
    if not isinstance(query, dict):
        raise ValueError(ERROR)
    name = normalize_name(query.get("name"))
    table = {"qname": name, "client-ip": None, "response-ip": None}
    client = query.get("client")
    if client is not None:
        table["client-ip"] = reverse_ip(client)
    answer = query.get("resp_ip")
    if answer is not None:
        table["response-ip"] = reverse_ip(answer)
    return name, table


def match_query(index, query):
    """Highest priority rule for one question, or None.

    Dimensions are consulted in KINDS order (query name first, then client
    address, then response address); within a dimension the index order
    already encodes longest-value-first and exact-before-wildcard.
    """
    name, table = _needles(query)
    for kind in KINDS:
        needle = table[kind]
        if needle is None:
            continue
        for item in index["buckets"][kind]:
            value = item["value"]
            if item["wildcard"]:
                # A wildcard suffix only matches names below the marker's
                # domain; the bare value itself is never a match.
                if needle.endswith("." + value):
                    return item
            elif needle == value or needle.endswith("." + value):
                return item
    return None


def _seal(name, hit):
    action = "none" if hit is None else hit["action"]
    trigger = "none" if hit is None else hit["value"]
    decision = "allowed" if hit is None else DECISION[hit["action"]]
    blob = "|".join((name, action, trigger, decision)).encode("ascii")
    return decision, hashlib.sha256(blob).digest()


def evaluate(records, query):
    """Decision for one question, without the stage trace."""
    result = open_eval_session(records, query)
    return {
        "state": result["state"],
        "stage": result["stage"],
        "reason": result["reason"],
        "decision": result["decision"],
        "action": result["action"],
        "trigger": result["trigger"],
        "digest": result["digest"],
    }


def open_eval_session(records, query):
    """Every stage in order; a refusal keeps only the stages it reached."""
    stages = list(STAGES)
    result = {
        "state": "rejected",
        "stage": "zone",
        "reason": "",
        "stages": ["zone"],
        "decision": None,
        "action": None,
        "trigger": None,
        "digest": None,
    }
    if not isinstance(records, (list, tuple)) or not records:
        result["reason"] = "bad_zone"
        return result
    if len(records) > MAX_RECORDS:
        result["reason"] = "bad_zone"
        return result
    for record in records:
        if not isinstance(record, dict):
            result["reason"] = "bad_zone"
            return result
        if record.get("type", "CNAME") != "CNAME":
            result["reason"] = "bad_zone"
            return result

    result["stage"] = "trigger"
    specs = []
    try:
        for record in records:
            spec = classify_owner(record.get("owner"))
            spec["ttl"] = _ttl_of(record)
            specs.append(spec)
    except ValueError:
        result["stages"] = stages[:2]
        result["reason"] = "bad_trigger"
        return result

    result["stage"] = "action"
    try:
        for record, spec in zip(records, specs):
            action, target = parse_action(record.get("rdata"))
            spec["action"] = action
            spec["target"] = target
    except ValueError:
        result["stages"] = stages[:3]
        result["reason"] = "bad_action"
        return result

    result["stage"] = "index"
    try:
        index = build_index(specs)
    except ValueError:
        result["stages"] = stages[:4]
        result["reason"] = "duplicate_rule"
        return result

    result["stage"] = "match"
    try:
        hit = match_query(index, query)
    except ValueError:
        result["stages"] = stages[:5]
        result["reason"] = "bad_query"
        return result

    name = normalize_name(query.get("name"))
    decision, digest = _seal(name, hit)
    result["state"] = "evaluated"
    result["stage"] = "verdict"
    result["stages"] = stages
    result["decision"] = decision
    result["action"] = "none" if hit is None else hit["action"]
    result["trigger"] = "none" if hit is None else hit["value"]
    result["digest"] = digest
    return result
