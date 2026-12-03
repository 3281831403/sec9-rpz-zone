"""Public smoke tests for the response policy zone evaluator."""

from __future__ import annotations

import pytest

from rpzzone import (
    DECISION,
    KINDS,
    MAX_TTL,
    NAMED_ACTIONS,
    STAGES,
    build_index,
    evaluate,
    match_query,
    normalize_name,
    open_eval_session,
    parameters,
    parse_action,
    parse_record,
    reverse_ip,
)


def rule(owner, rdata, ttl=3600, rtype="CNAME"):
    return {"owner": owner, "ttl": ttl, "rdata": rdata, "type": rtype}


def test_owner_case_and_trailing_root() -> None:
    spec = parse_record(rule("Example.COM", "."))
    assert spec["value"] == "example.com" and spec["kind"] == "qname"
    assert normalize_name("example.com.") == "example.com"
    with pytest.raises(ValueError):
        normalize_name("example.com..")
    with pytest.raises(ValueError):
        normalize_name("-example.com")
    with pytest.raises(ValueError):
        normalize_name("")


def test_label_width_and_wildcard_marker() -> None:
    wide = "a" * 63 + ".example.com."
    assert parse_record(rule(wide, "."))["labels"] == 3
    with pytest.raises(ValueError):
        parse_record(rule("a" * 64 + ".example.com", "."))
    starred = parse_record(rule("a*b.example.com.", "."))
    assert starred["wildcard"] is False
    assert starred["value"] == "a*b.example.com"
    wild = parse_record(rule("*.example.com.", "rpz-drop."))
    assert wild["wildcard"] is True and wild["labels"] == 2


def test_ttl_window_and_octet_range() -> None:
    with pytest.raises(ValueError):
        parse_record(rule("example.com", ".", ttl=-1))
    with pytest.raises(ValueError):
        parse_record(rule("example.com", ".", ttl=MAX_TTL + 1))
    assert parse_record(rule("example.com", ".", ttl=MAX_TTL))["ttl"] == MAX_TTL
    assert reverse_ip("10.0.0.1") == "1.0.0.10"
    with pytest.raises(ValueError):
        reverse_ip("10.0.0.300")
    with pytest.raises(ValueError):
        reverse_ip("10.0.0")
    with pytest.raises(ValueError):
        reverse_ip("010.0.0.1")


def test_action_names_and_duplicate_owners() -> None:
    assert parse_action("RPZ-Drop.")[0] == "drop"
    assert parse_action(".")[0] == "nxdomain"
    assert parse_action("rpz-passthru.") == ("passthru", None)
    assert parse_action("192.0.2.9") == ("redirect", "192.0.2.9")
    left = parse_record(rule("example.com", "."))
    right = parse_record(rule("example.com", "rpz-passthru."))
    with pytest.raises(ValueError):
        build_index([left, right])
    with pytest.raises(ValueError):
        build_index([])


def test_priority_between_exact_and_kind() -> None:
    wildcard = parse_record(rule("*.example.com", "rpz-passthru."))
    exact = parse_record(rule("example.com", "."))
    index = build_index([wildcard, exact])
    hit = match_query(index, {"name": "www.example.com"})
    assert hit["action"] == "nxdomain"
    by_name = parse_record(rule("example.com", "rpz-passthru."))
    by_client = parse_record(rule("1.0.0.10.rpz-client-ip", "rpz-drop."))
    index = build_index([by_name, by_client])
    verdict = evaluate(
        [
            rule("example.com", "rpz-passthru."),
            rule("1.0.0.10.rpz-client-ip", "rpz-drop."),
        ],
        {"name": "example.com", "client": "10.0.0.1"},
    )
    assert verdict["decision"] == "allowed"
    assert verdict["state"] == "evaluated" and len(verdict["digest"]) == 32
    assert set(NAMED_ACTIONS.values()) >= {"nxdomain", "drop"}
    assert DECISION["drop"] == "blocked" and KINDS[0] == "qname"
    session = open_eval_session([rule("example.com", ".")], {"name": "example.com"})
    assert session["stages"] == STAGES
    assert parameters()["max_ttl"] == MAX_TTL