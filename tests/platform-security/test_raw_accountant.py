import pytest

from backend.security.protocol import CRLF, CRLFCRLF, ProtocolRejection, RawRequestAccountant


def request_head(*, padding=0, fields=0, continuation=False, ending=CRLF):
    lines = [b"GET / HTTP/1.1", b"Host: 127.0.0.1:12345"]
    lines.extend(b"X-Test: 0" for _ in range(fields))
    if continuation:
        lines.append(b" folded-value")
    if padding:
        lines.append(b"X-Pad: " + b"a" * padding)
    return ending.join(lines) + ending + ending


def test_exact_raw_header_16384_is_accepted_and_16385_is_rejected():
    base = request_head(padding=1)
    padding = 16_384 - len(base) + 1
    head = request_head(padding=padding)
    accountant = RawRequestAccountant()
    accountant.receive(head)
    assert accountant.head_complete is True
    assert accountant.header_bytes == 16_384
    with pytest.raises(ProtocolRejection) as caught:
        RawRequestAccountant().receive(request_head(padding=padding + 1))
    assert caught.value.status == 431
    assert caught.value.code == "HEADERS_TOO_LARGE"


def test_header_over_limit_without_terminator_is_rejected_early():
    with pytest.raises(ProtocolRejection) as caught:
        RawRequestAccountant().receive(b"a" * 16_385)
    assert caught.value.status == 431


def test_exact_100_raw_fields_is_accepted_and_101_is_rejected():
    accountant = RawRequestAccountant()
    accountant.receive(request_head(fields=99))
    assert accountant.field_count == 100
    with pytest.raises(ProtocolRejection) as caught:
        RawRequestAccountant().receive(request_head(fields=100))
    assert caught.value.status == 431
    assert caught.value.code == "HEADERS_TOO_LARGE"


def test_folded_continuation_does_not_create_a_new_field():
    accountant = RawRequestAccountant()
    accountant.receive(request_head(fields=99, continuation=True))
    assert accountant.field_count == 100


def test_101_identical_content_length_fields_cannot_be_collapsed_by_parser():
    head = b"POST / HTTP/1.1" + CRLF + b"Host: x" + CRLF
    head += (b"Content-Length: 0" + CRLF) * 100 + CRLF
    with pytest.raises(ProtocolRejection) as caught:
        RawRequestAccountant().receive(head)
    assert caught.value.status == 431


@pytest.mark.parametrize(
    "head",
    [
        b"GET / HTTP/1.1\nHost: x\n\n",
        b"GET / HTTP/1.1\r\nHost: x\n\r\n",
        b"GET / HTTP/1.1\nHost: x\r\n\r\n",
        b"GET / HTTP/1.1\rHost: x\r\r",
    ],
)
def test_bare_lf_or_mixed_line_endings_are_rejected(head):
    with pytest.raises(ProtocolRejection) as caught:
        RawRequestAccountant().receive(head)
    assert caught.value.status == 400
    assert caught.value.code == "REQUEST_INVALID"


def test_every_split_around_crlf_delimiter_preserves_accounting():
    head = request_head(fields=2)
    for split in range(len(head) + 1):
        accountant = RawRequestAccountant()
        accountant.receive(head[:split])
        accountant.receive(head[split:])
        assert accountant.head_complete is True
        assert accountant.header_bytes == len(head)
        assert accountant.field_count == 3


def test_raw_body_accounting_includes_chunk_framing_extensions_and_trailers():
    head = b"POST / HTTP/1.1" + CRLF + b"Host: x" + CRLF + CRLF
    raw_body = b"4;ext=private" + CRLF + b"{}" + CRLF + b"0" + CRLF + b"X-T: 1" + CRLF + CRLF
    accountant = RawRequestAccountant(body_limit=len(raw_body))
    accountant.receive(head + raw_body[:5])
    accountant.receive(raw_body[5:])
    assert accountant.body_bytes == len(raw_body)
    with pytest.raises(ProtocolRejection) as caught:
        RawRequestAccountant(body_limit=len(raw_body) - 1).receive(head + raw_body)
    assert caught.value.status == 413
    assert caught.value.code == "BODY_TOO_LARGE"


def test_bytes_after_end_of_message_are_rejected_as_pipeline():
    accountant = RawRequestAccountant()
    accountant.receive(request_head())
    accountant.mark_end_of_message()
    with pytest.raises(ProtocolRejection) as caught:
        accountant.receive(b"GET /next HTTP/1.1" + CRLFCRLF)
    assert caught.value.status == 400
    assert caught.value.code == "PIPELINE_REJECTED"


def test_empty_tcp_read_is_not_request_data():
    accountant = RawRequestAccountant()
    accountant.receive(b"")
    assert accountant.head_complete is False
    assert accountant.header_bytes == 0
    assert accountant.body_bytes == 0


def test_head_crlf_rules_do_not_reject_coalesced_body_whitespace():
    head = (
        b"POST / HTTP/1.1"
        + CRLF
        + b"Host: 127.0.0.1:12345"
        + CRLF
        + b"Content-Length: 3"
        + CRLFCRLF
    )
    accountant = RawRequestAccountant()
    accountant.receive(head + b"{\n}")
    assert accountant.head_complete is True
