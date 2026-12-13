import json

import pytest

from backend.security.audit import SecurityAudit
from backend.security.headers import (
    build_error_response,
    build_response,
    encode_http_response,
)
from contracts.api.errors import ApiErrorResponse

CANARY = "private-canary-C:/outside/token-value"


def header_dict(response):
    return {key.decode("ascii"): value.decode("utf-8") for key, value in response.headers}


def test_error_envelope_is_valid_fixed_and_empty():
    response = build_error_response(403, "ORIGIN_REJECTED")
    payload = json.loads(response.body)
    validated = ApiErrorResponse.model_validate(payload)
    assert validated.error.code == "ORIGIN_REJECTED"
    assert validated.error.message == "The operation could not be completed."
    assert validated.error.details == {}
    assert CANARY not in response.body.decode("utf-8")


def test_every_mandatory_header_is_present_and_safe():
    response = build_error_response(400, "JSON_INVALID")
    headers = header_dict(response)
    assert headers["content-security-policy"] == (
        "default-src 'self'; script-src 'self'; style-src 'self'; "
        "img-src 'self' data:; font-src 'self'; connect-src 'self'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["referrer-policy"] == "no-referrer"
    assert headers["cross-origin-resource-policy"] == "same-origin"
    assert headers["cache-control"] == "no-store"
    assert headers["permissions-policy"] == "camera=(), microphone=(), geolocation=()"
    assert headers["connection"] == "close"
    assert headers["content-type"] == "application/json"
    assert "unsafe-inline" not in headers["content-security-policy"]
    assert "unsafe-eval" not in headers["content-security-policy"]


def test_content_length_counts_bytes_not_characters():
    response = build_response(200, '{"text":"€"}'.encode(), method="GET")
    assert header_dict(response)["content-length"] == str(len(response.body))
    assert response.body.decode("utf-8") == '{"text":"€"}'


def test_head_preserves_get_length_but_has_no_wire_body():
    get_response = build_error_response(403, "CSRF_REJECTED", method="GET")
    head_response = build_error_response(403, "CSRF_REJECTED", method="HEAD")
    assert head_response.body == b""
    assert (
        header_dict(head_response)["content-length"] == header_dict(get_response)["content-length"]
    )
    raw = encode_http_response(head_response)
    assert raw.endswith(bytes.fromhex("0d0a0d0a"))


def test_raw_http_encoding_has_one_head_and_exact_body():
    response = build_error_response(413, "BODY_TOO_LARGE")
    raw = encode_http_response(response)
    head, separator, body = raw.partition(bytes.fromhex("0d0a0d0a"))
    assert separator
    assert head.startswith(b"HTTP/1.1 413 ")
    assert body == response.body
    assert head.count(b"HTTP/1.1") == 1


def test_audit_records_only_allowlisted_bounded_fields():
    audit = SecurityAudit()
    audit.record(
        "REQUEST_REJECTED",
        code="HOST_REJECTED",
        method="POST",
        route_id="SESSION_BOOTSTRAP",
        status=400,
        observed=101,
        limit=100,
    )
    record = audit.records[0]
    assert record.event_name == "REQUEST_REJECTED"
    assert record.fields == {
        "code": "HOST_REJECTED",
        "method": "POST",
        "route_id": "SESSION_BOOTSTRAP",
        "status": 400,
        "observed": 101,
        "limit": 100,
    }
    assert CANARY not in repr(record)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"event_name": "lowercase", "code": "HOST_REJECTED"},
        {"event_name": "REQUEST_REJECTED", "code": CANARY},
        {"event_name": "REQUEST_REJECTED", "code": "HOST_REJECTED", "status": 99},
        {"event_name": "REQUEST_REJECTED", "code": "HOST_REJECTED", "observed": -1},
        {"event_name": "REQUEST_REJECTED", "code": "HOST_REJECTED", "limit": -1},
    ],
)
def test_audit_rejects_unsafe_or_unbounded_metadata(kwargs):
    audit = SecurityAudit()
    with pytest.raises(ValueError):
        audit.record(**kwargs)
    assert audit.records == ()


def test_audit_unknown_field_cannot_be_smuggled_in():
    audit = SecurityAudit()
    with pytest.raises(TypeError):
        audit.record("REQUEST_REJECTED", code="HOST_REJECTED", path=CANARY)
    assert audit.records == ()


def test_audit_history_is_bounded():
    audit = SecurityAudit(max_records=2)
    for index in range(3):
        audit.record("REQUEST_REJECTED", code="HOST_REJECTED", observed=index, limit=3)
    assert len(audit.records) == 2
    assert [record.fields["observed"] for record in audit.records] == [1, 2]


@pytest.mark.parametrize("max_records", [0, -1, 10_001])
def test_audit_capacity_must_be_positive_and_bounded(max_records):
    with pytest.raises(ValueError):
        SecurityAudit(max_records=max_records)
