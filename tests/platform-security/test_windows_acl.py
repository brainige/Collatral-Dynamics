import ctypes
import os
from dataclasses import replace
from pathlib import Path

import pytest

from backend.security.windows_acl import (
    ACE_INHERIT_ONLY,
    ACE_INHERITED,
    FILE_ALL_ACCESS,
    FILE_DELETE_CHILD,
    FILE_GENERIC_READ,
    GENERIC_ALL,
    WRITE_DAC,
    WRITE_OWNER,
    AclAce,
    AclAceType,
    AclPrincipal,
    AclSnapshot,
    PrivateAclFacts,
    WindowsAclError,
    WindowsAclProbe,
)

pytestmark = pytest.mark.skipif(
    os.name != "nt",
    reason="Windows security descriptor operations require Windows",
)

FAKE_PARENT = Path.cwd() / "fake-acl-fixtures"
FAKE_ROOT = FAKE_PARENT / "private-root"


def allow(principal, access_mask=FILE_ALL_ACCESS, *, inherited=False, ace_flags=None):
    if ace_flags is None:
        ace_flags = ACE_INHERITED if inherited else 0
    return AclAce(
        principal=principal,
        access_mask=access_mask,
        ace_type=AclAceType.ALLOW,
        inherited=inherited,
        ace_flags=ace_flags,
    )


def private_aces():
    return (
        allow(AclPrincipal.CURRENT_USER),
        allow(AclPrincipal.SYSTEM),
        allow(AclPrincipal.ADMINISTRATORS),
    )


def private_snapshot():
    return AclSnapshot(
        is_directory=True,
        is_reparse_point=False,
        owner_principal=AclPrincipal.CURRENT_USER,
        owned_by_current_user=True,
        dacl_present=True,
        dacl_protected=True,
        effective_current_user_access=FILE_ALL_ACCESS,
        aces=private_aces(),
    )


def parent_snapshot():
    return AclSnapshot(
        is_directory=True,
        is_reparse_point=False,
        owner_principal=AclPrincipal.CURRENT_USER,
        owned_by_current_user=True,
        dacl_present=True,
        dacl_protected=False,
        effective_current_user_access=FILE_ALL_ACCESS,
        aces=(
            allow(AclPrincipal.CURRENT_USER, inherited=True),
            allow(AclPrincipal.SYSTEM, inherited=True),
            allow(AclPrincipal.ADMINISTRATORS, inherited=True),
            allow(AclPrincipal.OTHER, FILE_GENERIC_READ, inherited=True),
        ),
    )


class FakeAclPort:
    def __init__(self):
        self.root = private_snapshot()
        self.parent = parent_snapshot()
        self.create_exception = None
        self.inspect_exception = None
        self.create_calls = []
        self.inspect_calls = []

    def create_private_directory(self, path):
        self.create_calls.append(path)
        if self.create_exception is not None:
            raise self.create_exception

    def inspect(self, path):
        self.inspect_calls.append(path)
        if self.inspect_exception is not None:
            raise self.inspect_exception
        if path == FAKE_ROOT:
            return self.root
        if path == FAKE_PARENT:
            return self.parent
        raise OSError("unexpected private fixture path and S-1-5-18")


def assert_rejection(call, code):
    with pytest.raises(WindowsAclError) as caught:
        call()
    assert caught.value.code == code
    assert str(caught.value) == code
    assert "fake-acl-fixtures" not in repr(caught.value)
    assert "S-1-5-18" not in repr(caught.value)
    return caught.value


def test_new_root_has_exact_private_profile_and_safe_facts():
    port = FakeAclPort()
    probe = WindowsAclProbe(port=port)

    facts = probe.initialize_new_root(FAKE_ROOT)

    assert facts == PrivateAclFacts(
        owner_verified=True,
        dacl_protected=True,
        current_user_full_control=True,
        parent_delete_child_restricted=True,
    )
    assert port.create_calls == [FAKE_ROOT]
    assert port.inspect_calls == [FAKE_PARENT, FAKE_ROOT, FAKE_PARENT]
    assert not hasattr(facts, "path")
    assert "S-1-5-18" not in repr(facts)


def test_inspect_current_rechecks_root_and_parent_without_creating_or_writing():
    port = FakeAclPort()
    probe = WindowsAclProbe(port=port)

    assert probe.inspect_current(FAKE_ROOT) == PrivateAclFacts(
        owner_verified=True,
        dacl_protected=True,
        current_user_full_control=True,
        parent_delete_child_restricted=True,
    )

    assert port.create_calls == []
    assert port.inspect_calls == [FAKE_ROOT, FAKE_PARENT]


def test_permissive_other_allow_ace_is_rejected_even_for_read_only_access():
    port = FakeAclPort()
    port.root = replace(port.root, aces=(*private_aces(), allow(AclPrincipal.OTHER, 0)))

    assert_rejection(
        lambda: WindowsAclProbe(port=port).inspect_current(FAKE_ROOT),
        "ACL_UNTRUSTED_ALLOW_REJECTED",
    )


def test_inherited_dacl_is_rejected_even_when_effective_aces_match():
    port = FakeAclPort()
    port.root = replace(port.root, dacl_protected=False)

    assert_rejection(
        lambda: WindowsAclProbe(port=port).inspect_current(FAKE_ROOT),
        "ACL_INHERITANCE_NOT_DISABLED",
    )


def test_inherited_allow_ace_is_rejected_even_with_protected_dacl():
    port = FakeAclPort()
    port.root = replace(
        port.root,
        aces=(
            allow(AclPrincipal.CURRENT_USER, inherited=True),
            allow(AclPrincipal.SYSTEM),
            allow(AclPrincipal.ADMINISTRATORS),
        ),
    )

    assert_rejection(
        lambda: WindowsAclProbe(port=port).inspect_current(FAKE_ROOT),
        "ACL_INHERITED_ACE_REJECTED",
    )


@pytest.mark.parametrize(
    "aces",
    [
        (allow(AclPrincipal.CURRENT_USER), allow(AclPrincipal.SYSTEM)),
        (
            allow(AclPrincipal.CURRENT_USER, FILE_GENERIC_READ),
            allow(AclPrincipal.SYSTEM),
            allow(AclPrincipal.ADMINISTRATORS),
        ),
        (*private_aces(), allow(AclPrincipal.CURRENT_USER)),
        (
            allow(AclPrincipal.CURRENT_USER),
            allow(AclPrincipal.SYSTEM),
            allow(AclPrincipal.ADMINISTRATORS),
            AclAce(AclPrincipal.OTHER, 0, AclAceType.DENY, False),
        ),
        (
            allow(AclPrincipal.CURRENT_USER),
            allow(AclPrincipal.SYSTEM),
            AclAce(AclPrincipal.ADMINISTRATORS, 0, AclAceType.UNSUPPORTED, False),
        ),
    ],
)
def test_root_rejects_missing_partial_duplicate_deny_and_unknown_aces(aces):
    port = FakeAclPort()
    port.root = replace(port.root, aces=aces)

    assert_rejection(
        lambda: WindowsAclProbe(port=port).inspect_current(FAKE_ROOT),
        "ACL_PRIVATE_PROFILE_REJECTED",
    )


def test_root_rejects_missing_dacl():
    port = FakeAclPort()
    port.root = replace(port.root, dacl_present=False, aces=())

    assert_rejection(
        lambda: WindowsAclProbe(port=port).inspect_current(FAKE_ROOT),
        "ACL_DACL_MISSING",
    )


def test_root_rejects_wrong_owner():
    port = FakeAclPort()
    port.root = replace(
        port.root,
        owner_principal=AclPrincipal.OTHER,
        owned_by_current_user=False,
    )

    assert_rejection(
        lambda: WindowsAclProbe(port=port).inspect_current(FAKE_ROOT),
        "ACL_OWNER_MISMATCH",
    )


@pytest.mark.parametrize(
    ("field", "value", "code"),
    [
        ("is_directory", False, "ACL_NOT_DIRECTORY"),
        ("is_reparse_point", True, "ACL_REPARSE_POINT_REJECTED"),
    ],
)
def test_root_rejects_non_directory_and_reparse_point(field, value, code):
    port = FakeAclPort()
    port.root = replace(port.root, **{field: value})

    assert_rejection(lambda: WindowsAclProbe(port=port).inspect_current(FAKE_ROOT), code)


def test_matching_dacl_does_not_replace_failed_effective_access_check():
    port = FakeAclPort()
    port.root = replace(port.root, effective_current_user_access=FILE_GENERIC_READ)

    assert_rejection(
        lambda: WindowsAclProbe(port=port).inspect_current(FAKE_ROOT),
        "ACL_CURRENT_USER_ACCESS_REJECTED",
    )


@pytest.mark.parametrize("access_mask", [FILE_DELETE_CHILD, GENERIC_ALL, FILE_ALL_ACCESS])
def test_untrusted_parent_delete_child_authority_is_rejected(access_mask):
    port = FakeAclPort()
    port.parent = replace(
        port.parent,
        aces=(*port.parent.aces, allow(AclPrincipal.OTHER, access_mask, inherited=True)),
    )

    assert_rejection(
        lambda: WindowsAclProbe(port=port).inspect_current(FAKE_ROOT),
        "ACL_PARENT_DELETE_CHILD_REJECTED",
    )


@pytest.mark.parametrize("access_mask", [WRITE_DAC, WRITE_OWNER])
def test_untrusted_parent_security_ownership_rights_are_rejected(access_mask):
    port = FakeAclPort()
    port.parent = replace(
        port.parent,
        aces=(*port.parent.aces, allow(AclPrincipal.OTHER, access_mask, inherited=True)),
    )

    assert_rejection(
        lambda: WindowsAclProbe(port=port).inspect_current(FAKE_ROOT),
        "ACL_PARENT_DELETE_CHILD_REJECTED",
    )


def test_parent_owned_by_other_is_rejected():
    port = FakeAclPort()
    port.parent = replace(
        port.parent,
        owner_principal=AclPrincipal.OTHER,
        owned_by_current_user=False,
    )

    assert_rejection(
        lambda: WindowsAclProbe(port=port).inspect_current(FAKE_ROOT),
        "ACL_PARENT_DELETE_CHILD_REJECTED",
    )


def test_inherit_only_untrusted_parent_ace_does_not_block_protected_root():
    port = FakeAclPort()
    port.parent = replace(
        port.parent,
        aces=(
            *port.parent.aces,
            allow(
                AclPrincipal.OTHER,
                FILE_ALL_ACCESS,
                inherited=True,
                ace_flags=ACE_INHERIT_ONLY | ACE_INHERITED,
            ),
        ),
    )

    facts = WindowsAclProbe(port=port).inspect_current(FAKE_ROOT)

    assert facts.parent_delete_child_restricted is True


def test_private_root_rejects_unexpected_ace_flags():
    port = FakeAclPort()
    port.root = replace(
        port.root,
        aces=(
            allow(AclPrincipal.CURRENT_USER, ace_flags=ACE_INHERIT_ONLY),
            allow(AclPrincipal.SYSTEM),
            allow(AclPrincipal.ADMINISTRATORS),
        ),
    )

    assert_rejection(
        lambda: WindowsAclProbe(port=port).inspect_current(FAKE_ROOT),
        "ACL_PRIVATE_PROFILE_REJECTED",
    )


def test_unknown_parent_ace_fails_closed():
    port = FakeAclPort()
    port.parent = replace(
        port.parent,
        aces=(AclAce(AclPrincipal.OTHER, 0, AclAceType.UNSUPPORTED, True, ACE_INHERITED),),
    )

    assert_rejection(
        lambda: WindowsAclProbe(port=port).inspect_current(FAKE_ROOT),
        "ACL_PARENT_DELETE_CHILD_REJECTED",
    )


def test_parent_read_only_other_allow_and_deny_aces_do_not_block_private_root():
    port = FakeAclPort()
    port.parent = replace(
        port.parent,
        aces=(
            *port.parent.aces,
            AclAce(AclPrincipal.OTHER, GENERIC_ALL, AclAceType.DENY, True, ACE_INHERITED),
        ),
    )

    facts = WindowsAclProbe(port=port).inspect_current(FAKE_ROOT)

    assert facts.parent_delete_child_restricted is True


def test_initialize_rejects_existing_root_without_attempting_to_weaken_it():
    port = FakeAclPort()
    port.create_exception = FileExistsError("private existing root S-1-5-18")

    assert_rejection(
        lambda: WindowsAclProbe(port=port).initialize_new_root(FAKE_ROOT),
        "ACL_ALREADY_EXISTS",
    )

    assert port.create_calls == [FAKE_ROOT]
    assert port.inspect_calls == [FAKE_PARENT]


def test_untrusted_parent_is_rejected_before_new_root_creation():
    port = FakeAclPort()
    port.parent = replace(
        port.parent,
        aces=(allow(AclPrincipal.OTHER, FILE_DELETE_CHILD),),
    )

    assert_rejection(
        lambda: WindowsAclProbe(port=port).initialize_new_root(FAKE_ROOT),
        "ACL_PARENT_DELETE_CHILD_REJECTED",
    )

    assert port.create_calls == []


@pytest.mark.parametrize("path", ["relative/root", "C:/", None, True])
def test_probe_rejects_invalid_or_volume_root_paths(path):
    assert_rejection(
        lambda: WindowsAclProbe(port=FakeAclPort()).inspect_current(path),
        "ACL_PATH_INVALID",
    )


def test_os_errors_are_replaced_with_safe_stable_codes():
    port = FakeAclPort()
    port.inspect_exception = OSError("private path, username, and S-1-5-18")

    assert_rejection(
        lambda: WindowsAclProbe(port=port).inspect_current(FAKE_ROOT),
        "ACL_OS_ERROR",
    )


def test_absolute_security_descriptor_buffer_matches_native_layout():
    from backend.security.windows_acl import (
        _SECURITY_DESCRIPTOR,
        _SECURITY_DESCRIPTOR_MIN_LENGTH,
    )

    assert ctypes.sizeof(_SECURITY_DESCRIPTOR) == _SECURITY_DESCRIPTOR_MIN_LENGTH


@pytest.fixture
def generated_acl_parent(tmp_path):
    parent = tmp_path / "windows-acl"
    parent.mkdir()
    return parent


@pytest.fixture
def generated_private_acl_parent(generated_acl_parent):
    from backend.security.windows_acl import _Win32AclPort

    parent = generated_acl_parent / "private-parent"
    _Win32AclPort().create_private_directory(parent)
    return parent


@pytest.mark.skipif(os.name != "nt", reason="Windows security descriptors require Windows")
def test_debug_real_adapter_inspection(generated_acl_parent):
    from backend.security.windows_acl import _Win32AclPort

    _Win32AclPort().inspect(generated_acl_parent)


@pytest.mark.skipif(os.name != "nt", reason="Windows security descriptors require Windows")
def test_real_new_root_profile_and_every_subsequent_inspection(generated_private_acl_parent):
    from backend.security.windows_acl import _Win32AclPort

    root = generated_private_acl_parent / "new-private-root"
    probe = WindowsAclProbe()

    facts = probe.initialize_new_root(root)
    snapshot = _Win32AclPort().inspect(root)

    assert snapshot.owner_principal is AclPrincipal.CURRENT_USER
    assert {
        (ace.principal, ace.access_mask, ace.ace_type, ace.ace_flags) for ace in snapshot.aces
    } == {
        (AclPrincipal.CURRENT_USER, FILE_ALL_ACCESS, AclAceType.ALLOW, 0),
        (AclPrincipal.SYSTEM, FILE_ALL_ACCESS, AclAceType.ALLOW, 0),
        (AclPrincipal.ADMINISTRATORS, FILE_ALL_ACCESS, AclAceType.ALLOW, 0),
    }
    assert root.is_dir()
    assert facts.current_user_full_control is True
    assert facts.dacl_protected is True
    assert facts.parent_delete_child_restricted is True
    assert probe.inspect_current(root) == facts


@pytest.mark.skipif(os.name != "nt", reason="Windows security descriptors require Windows")
def test_real_permissive_inherited_existing_root_is_rejected(generated_acl_parent):
    root = generated_acl_parent / "ordinary-inherited-root"
    root.mkdir()

    assert_rejection(
        lambda: WindowsAclProbe().inspect_current(root),
        "ACL_INHERITANCE_NOT_DISABLED",
    )


@pytest.mark.skipif(os.name != "nt", reason="Windows security descriptors require Windows")
def test_real_file_with_untrusted_acl_is_closed_and_rolled_back(generated_private_acl_parent):
    from backend.security.windows_acl import _Win32AclPort

    target = generated_private_acl_parent / "untrusted-staging-file"

    class UntrustedFilePort(_Win32AclPort):
        def inspect(self, path):
            snapshot = super().inspect(path)
            if Path(path) == target:
                return replace(
                    snapshot,
                    aces=(*snapshot.aces, allow(AclPrincipal.OTHER, 0)),
                )
            return snapshot

    probe = WindowsAclProbe(port=UntrustedFilePort())

    assert_rejection(
        lambda: probe.initialize_new_file(target),
        "ACL_UNTRUSTED_ALLOW_REJECTED",
    )
    assert not target.exists()


@pytest.mark.skipif(os.name != "nt", reason="Windows security descriptors require Windows")
def test_real_initialize_never_rewrites_an_existing_root(generated_private_acl_parent):
    root = generated_private_acl_parent / "pre-existing-root"
    root.mkdir()
    probe = WindowsAclProbe()

    assert_rejection(lambda: probe.initialize_new_root(root), "ACL_ALREADY_EXISTS")
    assert_rejection(lambda: probe.inspect_current(root), "ACL_INHERITANCE_NOT_DISABLED")
