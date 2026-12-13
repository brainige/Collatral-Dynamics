from types import SimpleNamespace

import pytest

from backend.security.launch import (
    EXPECTED_H11_VERSION,
    EXPECTED_UVICORN_VERSION,
    EXPECTED_WEBSOCKETS_VERSION,
    LaunchPolicy,
    SecurityConfigError,
    build_uvicorn_config,
    verified_bound_port,
    verify_runtime_compatibility,
)


async def dummy_app(scope, receive, send):
    return None


def test_reviewed_versions_are_accepted():
    verify_runtime_compatibility(
        EXPECTED_UVICORN_VERSION,
        EXPECTED_H11_VERSION,
        EXPECTED_WEBSOCKETS_VERSION,
    )
    verify_runtime_compatibility()


@pytest.mark.parametrize(
    ("uvicorn_version", "h11_version"),
    [
        ("0.54.0", EXPECTED_H11_VERSION),
        (EXPECTED_UVICORN_VERSION, "0.15.0"),
        ("unknown", EXPECTED_H11_VERSION),
    ],
)
def test_changed_or_unknown_protocol_versions_fail_closed(uvicorn_version, h11_version):
    with pytest.raises(SecurityConfigError) as caught:
        verify_runtime_compatibility(uvicorn_version, h11_version)
    assert caught.value.code == "SECURITY_CONFIG_UNSUPPORTED"


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "localhost", "127.0.0.2", "127.0.0.1.", "::1"])
def test_wildcard_alias_and_non_exact_addresses_are_rejected(host):
    with pytest.raises(SecurityConfigError) as caught:
        LaunchPolicy(host=host)
    assert caught.value.code == "LOOPBACK_ONLY"


@pytest.mark.parametrize("port", [-1, 1, 8000, 65535, True])
def test_only_os_selected_port_zero_is_accepted(port):
    with pytest.raises(SecurityConfigError):
        LaunchPolicy(port=port)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"header_bytes": 16_385},
        {"header_fields": 101},
        {"max_body_bytes": 1024 * 1024 + 1},
        {"shutdown_grace_seconds": 5.1},
        {"header_bytes": 0},
        {"header_fields": 0},
        {"max_body_bytes": 0},
        {"deadline_seconds": 0},
        {"shutdown_grace_seconds": 0},
    ],
)
def test_global_limits_cannot_be_raised_or_disabled(kwargs):
    with pytest.raises(SecurityConfigError):
        LaunchPolicy(**kwargs)


def test_closed_uvicorn_configuration_disables_alternate_transports_and_logging():
    policy = LaunchPolicy()
    config = build_uvicorn_config(dummy_app, policy)
    assert config.host == "127.0.0.1"
    assert config.port == 0
    assert config.workers == 1
    assert config.reload is False
    assert config.proxy_headers is False
    assert config.access_log is False
    assert config.server_header is False
    assert config.http2 is False
    assert config.ws.__name__ == "GuardedWebSocketsProtocol"
    assert config.ws_max_size == 256 * 1024
    assert config.ws_max_queue == 32
    assert config.ws_per_message_deflate is False
    assert config.uds is None
    assert config.fd is None
    assert config.ssl_keyfile is None
    assert config.ssl_certfile is None
    assert config.root_path == ""
    assert config.interface == "asgi3"
    assert config.loop == "asyncio"
    assert config.log_config is None
    assert config.log_level == "info"
    assert config.timeout_graceful_shutdown == 5.0
    assert config.http.__name__ == "GuardedH11Protocol"


def test_configuration_builder_has_no_socket_or_proxy_escape_hatch():
    with pytest.raises(TypeError):
        build_uvicorn_config(dummy_app, LaunchPolicy(), sockets=[])
    with pytest.raises(TypeError):
        LaunchPolicy(proxy_headers=True)


def fake_server(host, port):
    socket = SimpleNamespace(getsockname=lambda: (host, port))
    listener = SimpleNamespace(sockets=[socket])
    return SimpleNamespace(servers=[listener])


def test_actual_listener_must_be_one_numeric_loopback_os_port():
    assert verified_bound_port(fake_server("127.0.0.1", 49152)) == 49152


@pytest.mark.parametrize(
    "address", [("0.0.0.0", 49152), ("127.0.0.2", 49152), ("127.0.0.1", 0), ("::1", 49152)]
)
def test_actual_listener_rejects_unsafe_or_unselected_addresses(address):
    with pytest.raises(SecurityConfigError):
        verified_bound_port(fake_server(*address))


def test_missing_or_multiple_listeners_fail_closed():
    with pytest.raises(SecurityConfigError):
        verified_bound_port(SimpleNamespace(servers=[]))
    server = SimpleNamespace(
        servers=[
            fake_server("127.0.0.1", 49152).servers[0],
            fake_server("127.0.0.1", 49153).servers[0],
        ]
    )
    with pytest.raises(SecurityConfigError):
        verified_bound_port(server)
