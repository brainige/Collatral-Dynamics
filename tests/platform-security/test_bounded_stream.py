import asyncio

import pytest
from test_middleware import scope

from backend.security.middleware import (
    BoundedByteStream,
    RequestDeadline,
    RequestLimits,
    RequestRejection,
    ResponseProtocolError,
    RouteResourceProfile,
)


def messages(chunks):
    queued = []
    for index, body in enumerate(chunks):
        message = {
            "type": "http.request",
            "more_body": index < len(chunks) - 1,
        }
        if body is not None:
            message["body"] = body
        queued.append(message)

    async def receive():
        if queued:
            return queued.pop(0)
        return {"type": "http.disconnect"}

    return receive


def make_stream(chunks, limit=16):
    profile = RouteResourceProfile(
        route_id="TEST_STREAM",
        request_body_limit=limit,
        stream_request=True,
    )
    limits = RequestLimits(lambda *_args: None, resource_profiles=None)
    return limits.stream(
        messages(chunks),
        RequestDeadline(5),
        profile,
        scope(),
    )


def test_public_stream_reads_chunks_and_tracks_actual_bytes_and_completion():
    stream = make_stream([b"ab", b"cde"])
    assert isinstance(stream, BoundedByteStream)
    assert stream.total_bytes == 0
    assert not stream.complete
    assert asyncio.run(stream.read()) == b"ab"
    assert stream.total_bytes == 2
    assert not stream.complete
    assert asyncio.run(stream.read()) == b"cde"
    assert stream.total_bytes == 5
    assert stream.complete
    with pytest.raises(ResponseProtocolError):
        asyncio.run(stream.read())


def test_public_stream_supports_async_iteration():
    stream = make_stream([b"a", b"", b"bc"])

    async def collect():
        return [chunk async for chunk in stream]

    assert asyncio.run(collect()) == [b"a", b"", b"bc"]
    assert stream.complete
    assert stream.total_bytes == 3


def test_public_stream_rejects_over_limit_input():
    stream = make_stream([b"1234"], limit=3)
    with pytest.raises(RequestRejection) as caught:
        asyncio.run(stream.read())
    assert caught.value.status == 413
    assert caught.value.code == "BODY_TOO_LARGE"
    assert not stream.complete


def test_final_empty_message_without_body_key_reads_and_iterates_as_empty_bytes():
    stream = make_stream([None])
    assert asyncio.run(stream.read()) == b""
    assert stream.complete
    assert stream.total_bytes == 0

    iterated = make_stream([None])

    async def collect():
        return [chunk async for chunk in iterated]

    assert asyncio.run(collect()) == [b""]
    assert iterated.complete
