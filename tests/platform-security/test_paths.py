import os
import stat
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest

from backend.security.paths import (
    DRIVE_FIXED,
    DRIVE_REMOTE,
    FILE_PERSISTENT_ACLS,
    PathPolicy,
    PathRejection,
    RootChangeConfirmation,
    SafePath,
    StoragePurpose,
    VolumeFacts,
    WindowsVolumeProbe,
)
from backend.security.resources import TemporaryBudget
from backend.security.windows_acl import PrivateAclFacts, WindowsAclError

pytestmark = pytest.mark.skipif(
    os.name != "nt",
    reason="PathPolicy and its Windows ACL/storage boundary require Windows",
)


def test_staging_uses_temporary_budget_and_releases_it_after_cleanup(layout):
    _, root, main, worktree, _, _ = layout
    budget = TemporaryBudget(
        lambda: (100 * 1024**3, 50 * 1024**3),
        per_operation_limit=4,
        total_limit=8,
    )
    policy = PathPolicy(
        (main, worktree),
        volume_probe=FakeVolumeProbe(Path(root).anchor),
        temporary_budget=budget,
        acl_probe=FakeAclProbe(),
    )
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    staged = area.create_file(max_bytes=8)
    staged.write(b"1234")
    assert budget.used_by(area.operation_id) == 4
    assert budget.total_used == 4
    assert_rejection(
        lambda: staged.write(b"5"),
        "TEMPORARY_OPERATION_LIMIT_EXCEEDED",
    )
    assert staged.bytes_written == 4
    staged.close()
    policy.cleanup_staging(
        selection.storage_id,
        area.operation_id,
        area.path,
        confirmed=True,
    )
    assert budget.total_used == 0
    assert budget.used_by(area.operation_id) == 0


class FakeVolumeProbe:
    def __init__(self, volume_root, drive_type=DRIVE_FIXED, persistent_acls=True):
        self.volume_root = volume_root
        self.drive_type = drive_type
        self.filesystem_flags = FILE_PERSISTENT_ACLS if persistent_acls else 0
        self.calls = []

    def inspect(self, path):
        self.calls.append(path)
        return VolumeFacts(self.volume_root, self.drive_type, self.filesystem_flags)


class FakeAclProbe:
    def __init__(self):
        self.initialize_calls = []
        self.initialize_file_calls = []
        self.inspect_calls = []
        self.inspect_errors = {}

    @staticmethod
    def facts():
        return PrivateAclFacts(
            owner_verified=True,
            dacl_protected=True,
            current_user_full_control=True,
            parent_delete_child_restricted=True,
        )

    def initialize_new_root(self, path):
        candidate = Path(path)
        self.initialize_calls.append(candidate)
        candidate.mkdir()
        return self.facts()

    def initialize_new_file(self, path):
        candidate = Path(path)
        self.initialize_file_calls.append(candidate)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
        try:
            return os.open(candidate, flags, 0o600)
        except FileExistsError:
            raise WindowsAclError("ACL_ALREADY_EXISTS") from None
        except OSError:
            raise WindowsAclError("ACL_OS_ERROR") from None

    def inspect_current(self, path):
        candidate = Path(path)
        self.inspect_calls.append(candidate)
        error = self.inspect_errors.get(candidate)
        if error is not None:
            raise error
        return self.facts()


@pytest.fixture
def layout(tmp_path):
    main = tmp_path / "main-repository"
    worktree = tmp_path / "worktree-repository"
    main.mkdir()
    worktree.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    canary = outside / "canary.txt"
    canary.write_bytes(b"outside-canary")
    root = tmp_path / "selected-data" / "application"
    probe = FakeVolumeProbe(Path(tmp_path).anchor)
    policy = PathPolicy((main, worktree), volume_probe=probe, acl_probe=FakeAclProbe())
    return policy, root, main, worktree, outside, canary


def select(policy, root):
    return policy.select_root(root, authenticated=True)


def select_with_acl(layout, acl_probe):
    _, root, main, worktree, _, _ = layout
    policy = PathPolicy(
        (main, worktree),
        volume_probe=FakeVolumeProbe(Path(root).anchor),
        acl_probe=acl_probe,
    )
    return policy, select(policy, root)


def make_junction(link, target):
    if os.name != "nt":
        pytest.skip("Junction creation requires Windows")
    system_root = os.environ.get("SYSTEMROOT")
    if not system_root:
        raise RuntimeError("SystemRoot is required for junction tests")
    command = Path(system_root) / "System32" / "cmd.exe"
    completed = subprocess.run(  # noqa: S603 - fixed system executable and generated paths
        [str(command), "/d", "/c", "mklink", "/J", str(link), str(target)],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert completed.returncode == 0, (
        "Junction creation is mandatory for this Windows suite: "
        f"exit={completed.returncode}, stdout={completed.stdout!r}, stderr={completed.stderr!r}"
    )
    assert link.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT


def make_symlink(link, target, *, directory):
    try:
        os.symlink(target, link, target_is_directory=directory)
    except OSError as error:
        if getattr(error, "winerror", None) == 1314:
            pytest.skip(
                "This host does not grant unprivileged symlink creation; "
                "the mandatory junction/reparse tests still run"
            )
        raise
    assert link.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT


def assert_rejection(call, code):
    with pytest.raises(PathRejection) as caught:
        call()
    assert caught.value.code == code
    assert caught.value.status in range(400, 600)
    assert str(caught.value) == code
    return caught.value


def test_path_rejection_has_only_safe_status_and_code():
    rejection = PathRejection(400, "PATH_UNSAFE")

    assert rejection.status == 400
    assert rejection.code == "PATH_UNSAFE"
    assert str(rejection) == "PATH_UNSAFE"
    assert "private-canary" not in repr(rejection)


@pytest.mark.parametrize("status", [True, 199, 302, 600, 400.0, "400"])
def test_path_rejection_rejects_invalid_status(status):
    with pytest.raises(ValueError):
        PathRejection(status, "PATH_UNSAFE")


@pytest.mark.parametrize("code", [True, None, "", "lowercase", "HAS SPACE", "X" * 65])
def test_path_rejection_rejects_invalid_code(code):
    with pytest.raises(ValueError):
        PathRejection(400, code)


def test_policy_documents_the_non_atomic_windows_boundary():
    assert "not atomic" in PathPolicy.__doc__
    assert "same-user" in PathPolicy.__doc__


def test_policy_requires_both_distinct_repository_roots(tmp_path):
    main = tmp_path / "main"
    main.mkdir()

    with pytest.raises(ValueError):
        PathPolicy((main,))
    with pytest.raises(ValueError):
        PathPolicy((main, main))
    with pytest.raises(ValueError):
        PathPolicy(())


def test_startup_has_no_implicit_root_and_unauthenticated_selection_has_no_effect(layout):
    policy, root, _, _, _, _ = layout

    assert policy.selected_root is None
    assert_rejection(
        lambda: policy.create_storage_id("0" * 32, StoragePurpose.WORLD),
        "DATA_ROOT_REQUIRED",
    )
    assert_rejection(
        lambda: policy.select_root(root, authenticated=False), "AUTHENTICATION_REQUIRED"
    )
    assert_rejection(lambda: policy.select_root(root, authenticated=1), "AUTHENTICATION_REQUIRED")
    assert not root.exists()


def test_root_selection_creates_each_missing_component_and_returns_opaque_id(layout, monkeypatch):
    policy, root, _, _, _, _ = layout
    mkdir_calls = []
    original_mkdir = Path.mkdir

    def recording_mkdir(self, *args, **kwargs):
        mkdir_calls.append((self, kwargs.copy()))
        return original_mkdir(self, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", recording_mkdir)

    selection = select(policy, root)

    assert selection.path == root
    assert selection.path.is_dir()
    assert len(selection.storage_id) == 32
    assert selection.storage_id.islower()
    int(selection.storage_id, 16)
    assert policy.selected_root == selection
    created = [call for call in mkdir_calls if call[0] == root or call[0] in root.parents]
    assert [call[0] for call in created] == [root.parent, root]
    assert all("parents" not in call[1] or not call[1]["parents"] for call in created)


def test_forward_slash_absolute_drive_root_is_supported(layout):
    policy, root, _, _, _, _ = layout
    forward_root = str(root).replace("\\", "/")

    selection = select(policy, forward_root)

    assert selection.path == root
    assert selection.path.is_dir()


@pytest.mark.parametrize(
    "root",
    [
        None,
        True,
        "",
        "relative/data",
        ".",
        "..",
        "C:relative",
        "C:",
        "C:\\",
        "C:/",
        r"\\server\share\data",
        r"\\?\C:\data",
        r"\\?\UNC\server\share\data",
        r"\\.\C:\data",
        r"\??\C:\data",
        r"C:\folder:stream",
        r"C:\folder:stream:ads",
        r"C:\folder\..\other",
        r"C:\folder\.",
        r"C:\folder\CON",
        r"C:\folder\con.txt",
        r"C:\folder\LPT1",
        r"C:\folder\trailing.",
        r"C:\folder\trailing ",
        "C:\\folder\x00name",
        "C:\\folder\x1fname",
        r"C:\folder\\double",
    ],
)
def test_root_syntax_rejects_relative_namespace_volume_ads_and_ambiguous_forms(layout, root):
    _, _, main, worktree, _, _ = layout
    probe = FakeVolumeProbe(Path(main).anchor)
    policy = PathPolicy((main, worktree), volume_probe=probe)

    assert_rejection(lambda: select(policy, root), "DATA_ROOT_UNSUPPORTED")
    assert probe.calls == []
    assert policy.selected_root is None


@pytest.mark.parametrize("drive_type", [0, 1, 2, DRIVE_REMOTE, 5, 6])
def test_non_fixed_volume_is_rejected_before_root_creation(layout, drive_type):
    _, root, main, worktree, _, _ = layout
    probe = FakeVolumeProbe(Path(root).anchor, drive_type)
    policy = PathPolicy((main, worktree), volume_probe=probe)

    assert_rejection(lambda: select(policy, root), "DATA_ROOT_UNSUPPORTED")
    assert not root.exists()


def test_fixed_volume_without_persistent_acls_is_rejected_before_root_creation(layout):
    _, root, main, worktree, _, _ = layout
    probe = FakeVolumeProbe(Path(root).anchor, persistent_acls=False)
    policy = PathPolicy(
        (main, worktree),
        volume_probe=probe,
        acl_probe=FakeAclProbe(),
    )

    assert_rejection(lambda: select(policy, root), "DATA_ROOT_UNSUPPORTED")
    assert not root.exists()


def test_volume_probe_result_must_match_the_selected_drive(layout):
    _, root, main, worktree, _, _ = layout
    other_drive = "Z:\\" if Path(root).drive.upper() != "Z:" else "Y:\\"
    probe = FakeVolumeProbe(other_drive)
    policy = PathPolicy((main, worktree), volume_probe=probe)

    assert_rejection(lambda: select(policy, root), "DATA_ROOT_UNSUPPORTED")
    assert not root.exists()


def test_real_windows_volume_probe_confirms_a_fixed_local_root(layout):
    if os.name != "nt":
        pytest.skip("PathPolicy's real volume probe is Windows-only")
    _, root, main, worktree, _, _ = layout
    probe = WindowsVolumeProbe()
    policy = PathPolicy((main, worktree), volume_probe=probe, acl_probe=FakeAclProbe())

    selection = select(policy, root)
    facts = probe.inspect(str(selection.path))

    assert facts.drive_type == DRIVE_FIXED
    assert facts.filesystem_flags & FILE_PERSISTENT_ACLS
    assert facts.volume_root.upper() == selection.path.anchor.upper()


@pytest.mark.parametrize("relation", ["same", "child", "parent", "case"])
def test_repository_ancestry_is_rejected_in_either_direction(layout, relation):
    policy, _, main, _, _, _ = layout
    candidates = {
        "same": main,
        "child": main / "private-data",
        "parent": main.parent,
        "case": Path(str(main).swapcase()),
    }
    candidate = candidates[relation]

    assert_rejection(lambda: select(policy, candidate), "DATA_ROOT_UNSUPPORTED")
    if relation == "child":
        assert not candidate.exists()


def test_repository_root_reparse_point_is_rejected(tmp_path):
    real_repo = tmp_path / "real-repo"
    real_repo.mkdir()
    linked_repo = tmp_path / "linked-repo"
    make_junction(linked_repo, real_repo)

    assert_rejection(lambda: PathPolicy((linked_repo, real_repo)), "REPARSE_POINT_REJECTED")


def test_junction_root_is_rejected_without_touching_outside_canary(layout):
    policy, _, _, _, outside, canary = layout
    link = outside.parent / "junction-root"
    make_junction(link, outside)

    rejection = assert_rejection(lambda: select(policy, link), "REPARSE_POINT_REJECTED")

    assert canary.read_bytes() == b"outside-canary"
    assert str(link) not in str(rejection)
    assert list(outside.iterdir()) == [canary]


def test_root_change_requires_exact_old_and_new_confirmation_without_creating_candidate(layout):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)
    new_root = root.parent / "new-application"

    assert_rejection(
        lambda: select(policy, new_root),
        "ROOT_CONFIRMATION_REQUIRED",
    )
    for confirmation in (
        RootChangeConfirmation("wrong-old", str(new_root)),
        RootChangeConfirmation(str(selection.path), "wrong-new"),
        RootChangeConfirmation(str(selection.path).swapcase(), str(new_root)),
    ):
        assert_rejection(
            lambda confirmation=confirmation: policy.select_root(
                root=new_root, authenticated=True, confirmation=confirmation
            ),
            "ROOT_CONFIRMATION_MISMATCH",
        )
    assert not new_root.exists()
    assert policy.selected_root == selection


def test_exact_root_change_preserves_old_state_and_performs_no_migration(layout):
    policy, root, _, _, _, _ = layout
    old_selection = select(policy, root)
    old_id = policy.create_storage_id(old_selection.storage_id, StoragePurpose.WORLD)
    old_path = policy.resolve(old_selection.storage_id, old_id, StoragePurpose.WORLD).path
    old_path.mkdir()
    (old_path / "previous.txt").write_bytes(b"previous-state")
    new_root = root.parent / "new-application"
    confirmation = RootChangeConfirmation(str(old_selection.path), os.fspath(new_root))

    new_selection = policy.select_root(new_root, authenticated=True, confirmation=confirmation)

    assert new_selection.storage_id != old_selection.storage_id
    assert (old_path / "previous.txt").read_bytes() == b"previous-state"
    assert not (new_root / StoragePurpose.WORLD.value).exists()
    assert_rejection(
        lambda: policy.resolve(old_selection.storage_id, old_id, StoragePurpose.WORLD),
        "STORAGE_ID_UNKNOWN",
    )


def test_selected_root_and_purpose_directories_use_private_acl(layout):
    probe = FakeAclProbe()
    policy, selection = select_with_acl(layout, probe)
    _, root, _, _, _, _ = layout

    opaque_id = policy.create_storage_id(selection.storage_id, StoragePurpose.WORLD)
    safe = policy.resolve(selection.storage_id, opaque_id, StoragePurpose.WORLD)

    assert root in probe.inspect_calls
    assert root / StoragePurpose.WORLD.value in probe.initialize_calls
    assert safe.path.parent == root / StoragePurpose.WORLD.value


def test_opaque_ids_map_to_exact_purpose_directories(layout):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)

    ids = {
        purpose: policy.create_storage_id(selection.storage_id, purpose)
        for purpose in StoragePurpose
    }
    resolved = {
        purpose: policy.resolve(selection.storage_id, opaque_id, purpose)
        for purpose, opaque_id in ids.items()
    }

    for purpose, opaque_id in ids.items():
        safe = resolved[purpose]
        assert isinstance(safe, SafePath)
        assert safe.path == root / purpose.value / opaque_id
        assert safe.path.parent.is_dir()
        assert not safe.path.exists()
        assert safe.storage_id == selection.storage_id
        assert safe.opaque_id == opaque_id
        assert safe.purpose is purpose
        assert len(opaque_id) == 32
        int(opaque_id, 16)


def test_purpose_string_is_an_exact_enum_value_not_a_path(layout):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)
    opaque_id = policy.create_storage_id(selection.storage_id, "worlds")

    safe = policy.resolve(selection.storage_id, opaque_id, "worlds")

    assert safe.purpose is StoragePurpose.WORLD
    for purpose in ("../worlds", "worlds/other", "WORLD", "staging", "", None, True):
        assert_rejection(
            lambda purpose=purpose: policy.resolve(selection.storage_id, opaque_id, purpose),
            "PATH_UNSAFE",
        )


@pytest.mark.parametrize(
    "opaque_id",
    [
        None,
        True,
        1,
        "",
        ".",
        "..",
        "../other",
        r"..\other",
        "other/child",
        r"other\child",
        "%2e%2e%2fother",
        "%2E%2E%5Cother",
        "C:other",
        r"C:\other",
        r"\\server\share\other",
        r"\\?\C:\other",
        r"\\.\nul",
        "name:ads",
        "CON",
        "con.txt",
        "NUL",
        "COM1",
        "LPT9",
        "trailing.",
        "trailing ",
        "line\nfeed",
        "STORAGE~1",
        "A" * 32,
        "0" * 31,
        "0" * 33,
        "g" * 32,
    ],
)
def test_unsafe_user_model_archive_and_relative_ids_are_rejected(layout, opaque_id):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)

    assert_rejection(
        lambda: policy.resolve(selection.storage_id, opaque_id, StoragePurpose.WORLD),
        "PATH_UNSAFE",
    )


def test_unknown_well_formed_storage_and_opaque_ids_fail_closed(layout):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)

    assert_rejection(
        lambda: policy.resolve("0" * 32, "1" * 32, StoragePurpose.WORLD),
        "STORAGE_ID_UNKNOWN",
    )
    assert_rejection(
        lambda: policy.resolve(selection.storage_id, "1" * 32, StoragePurpose.WORLD),
        "OPAQUE_ID_UNKNOWN",
    )


def test_case_collision_is_rejected_even_when_windows_resolves_the_name(layout, monkeypatch):
    policy, root, _, _, _, canary = layout
    monkeypatch.setattr(
        "backend.security.paths.secrets.token_hex",
        lambda _nbytes: "abcdef" * 5 + "ab",
    )
    selection = select(policy, root)
    opaque_id = policy.create_storage_id(selection.storage_id, StoragePurpose.WORLD)
    safe = policy.resolve(selection.storage_id, opaque_id, StoragePurpose.WORLD)
    colliding = safe.path.with_name(opaque_id.upper())
    colliding.mkdir()
    (colliding / "canary.txt").write_bytes(b"collision-canary")

    assert_rejection(
        lambda: policy.resolve(selection.storage_id, opaque_id, StoragePurpose.WORLD),
        "CASE_COLLISION_REJECTED",
    )
    assert (colliding / "canary.txt").read_bytes() == b"collision-canary"
    assert canary.read_bytes() == b"outside-canary"


def test_existing_hard_linked_resolved_file_is_rejected(layout):
    policy, root, _, _, outside, _ = layout
    selection = select(policy, root)
    opaque_id = policy.create_storage_id(selection.storage_id, StoragePurpose.ATTACHMENT)
    safe = policy.resolve(selection.storage_id, opaque_id, StoragePurpose.ATTACHMENT)
    safe.path.write_bytes(b"attachment")
    alias = outside / "hard-link-alias"
    os.link(safe.path, alias)

    assert_rejection(
        lambda: policy.resolve(selection.storage_id, opaque_id, StoragePurpose.ATTACHMENT),
        "HARD_LINK_REJECTED",
    )
    assert alias.read_bytes() == b"attachment"
    assert safe.path.read_bytes() == b"attachment"


def test_junction_target_is_rejected_on_every_resolve(layout):
    policy, root, _, _, outside, canary = layout
    selection = select(policy, root)
    opaque_id = policy.create_storage_id(selection.storage_id, StoragePurpose.EXPORT)
    safe = policy.resolve(selection.storage_id, opaque_id, StoragePurpose.EXPORT)
    make_junction(safe.path, outside)

    assert_rejection(
        lambda: policy.resolve(selection.storage_id, opaque_id, StoragePurpose.EXPORT),
        "REPARSE_POINT_REJECTED",
    )
    assert canary.read_bytes() == b"outside-canary"
    assert list(outside.iterdir()) == [canary]


def test_directory_symlink_target_is_rejected_without_following_it(layout):
    policy, root, _, _, outside, canary = layout
    selection = select(policy, root)
    opaque_id = policy.create_storage_id(selection.storage_id, StoragePurpose.IMPORT)
    safe = policy.resolve(selection.storage_id, opaque_id, StoragePurpose.IMPORT)
    make_symlink(safe.path, outside, directory=True)

    assert_rejection(
        lambda: policy.resolve(selection.storage_id, opaque_id, StoragePurpose.IMPORT),
        "REPARSE_POINT_REJECTED",
    )
    assert canary.read_bytes() == b"outside-canary"


def test_root_replaced_by_junction_fails_closed_on_next_use(layout):
    policy, root, _, _, outside, canary = layout
    selection = select(policy, root)
    opaque_id = policy.create_storage_id(selection.storage_id, StoragePurpose.WORLD)
    moved = root.with_name("original-application")
    root.rename(moved)
    make_junction(root, outside)

    assert_rejection(
        lambda: policy.resolve(selection.storage_id, opaque_id, StoragePurpose.WORLD),
        "REPARSE_POINT_REJECTED",
    )
    assert canary.read_bytes() == b"outside-canary"
    assert not (outside / StoragePurpose.WORLD.value).exists()


def test_staging_creates_and_rechecks_private_acl_directories(layout):
    probe = FakeAclProbe()
    policy, selection = select_with_acl(layout, probe)
    _, root, _, _, _, _ = layout
    staging_root = root / "staging"

    area = policy.create_staging(selection.storage_id)
    staged = area.create_file(max_bytes=4)
    staged.write(b"data")
    staged.close()
    inspections_before_cleanup = probe.inspect_calls.count(area.path.path)
    policy.cleanup_staging(
        selection.storage_id,
        area.operation_id,
        area.path,
        confirmed=True,
    )
    second = policy.create_staging(selection.storage_id)

    assert probe.initialize_calls == [
        root.parent,
        root,
        staging_root,
        area.path.path,
        second.path.path,
    ]
    assert staging_root in probe.inspect_calls
    assert area.path.path in probe.inspect_calls
    assert inspections_before_cleanup >= 2
    assert probe.inspect_calls.count(area.path.path) > inspections_before_cleanup


def test_staging_file_creation_fails_closed_when_private_acl_is_rejected(layout):
    probe = FakeAclProbe()
    policy, selection = select_with_acl(layout, probe)
    area = policy.create_staging(selection.storage_id)
    probe.inspect_errors[area.path.path] = WindowsAclError("ACL_UNTRUSTED_ALLOW_REJECTED")

    assert_rejection(
        lambda: area.create_file(max_bytes=4),
        "ACL_UNTRUSTED_ALLOW_REJECTED",
    )
    assert list(area.path.path.iterdir()) == []


def test_cleanup_fails_closed_when_private_acl_is_rejected(layout):
    probe = FakeAclProbe()
    policy, selection = select_with_acl(layout, probe)
    area = policy.create_staging(selection.storage_id)
    staged = area.create_file(max_bytes=4)
    staged.write(b"safe")
    staged.close()
    probe.inspect_errors[area.path.path] = WindowsAclError("ACL_UNTRUSTED_ALLOW_REJECTED")

    assert_rejection(
        lambda: policy.cleanup_staging(
            selection.storage_id,
            area.operation_id,
            area.path,
            confirmed=True,
        ),
        "ACL_UNTRUSTED_ALLOW_REJECTED",
    )
    assert staged.path.path.read_bytes() == b"safe"


@pytest.mark.skipif(os.name != "nt", reason="Real ACL selection requires Windows")
def test_real_selection_rejects_an_inherited_existing_root(layout):
    _, root, main, worktree, _, _ = layout
    root.parent.mkdir()
    root.mkdir()
    policy = PathPolicy(
        (main, worktree),
        volume_probe=FakeVolumeProbe(Path(root).anchor),
    )

    assert_rejection(
        lambda: select(policy, root),
        "ACL_INHERITANCE_NOT_DISABLED",
    )
    assert policy.selected_root is None


@pytest.mark.skipif(os.name != "nt", reason="Real ACL staging requires Windows")
def test_real_staging_has_verified_private_acl(layout):
    from backend.security.windows_acl import WindowsAclProbe, _Win32AclPort

    _, root, main, worktree, _, _ = layout
    port = _Win32AclPort()
    port.create_private_directory(root.parent)
    port.create_private_directory(root)
    policy = PathPolicy(
        (main, worktree),
        volume_probe=FakeVolumeProbe(Path(root).anchor),
        acl_probe=WindowsAclProbe(port=port),
    )
    selection = select(policy, root)

    area = policy.create_staging(selection.storage_id)
    staged = area.create_file(max_bytes=4)
    staged.write(b"data")
    staged.close()

    facts = WindowsAclProbe(port=port).inspect_current(area.path.path)
    file_facts = WindowsAclProbe(port=port).inspect_current_file(staged.path.path)
    snapshot = port.inspect(staged.path.path)
    assert facts.owner_verified is True
    assert facts.dacl_protected is True
    assert facts.current_user_full_control is True
    assert facts.parent_delete_child_restricted is True
    assert file_facts == facts
    assert snapshot.is_directory is False
    assert snapshot.owner_principal.value == "current_user"
    assert {
        (ace.principal.value, ace.access_mask, ace.ace_type.value, ace.ace_flags)
        for ace in snapshot.aces
    } == {
        ("current_user", 0x1F01FF, "allow", 0),
        ("system", 0x1F01FF, "allow", 0),
        ("administrators", 0x1F01FF, "allow", 0),
    }


def test_fresh_staging_uses_server_generated_operation_ids(layout):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)

    first = policy.create_staging(selection.storage_id)
    second = policy.create_staging(selection.storage_id)

    assert first.path.path == root / "staging" / first.operation_id
    assert second.path.path == root / "staging" / second.operation_id
    assert first.operation_id != second.operation_id
    assert len(first.operation_id) == 32
    int(first.operation_id, 16)
    assert first.path.path.is_dir()
    assert list(first.path.path.iterdir()) == []
    assert not first.cleaned


def test_staging_file_is_exclusive_bounded_and_fsynced(layout, monkeypatch):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    fsync_calls = []
    real_fsync = os.fsync

    def recording_fsync(fd):
        fsync_calls.append(fd)
        return real_fsync(fd)

    monkeypatch.setattr(os, "fsync", recording_fsync)
    staged = area.create_file(max_bytes=4)
    assert staged.write(b"12") == 2
    assert staged.write(b"34") == 2
    assert staged.bytes_written == 4
    assert_rejection(lambda: staged.write(b"5"), "STAGING_FILE_TOO_LARGE")
    staged.fsync()
    staged.close()
    staged.close()

    assert staged.closed
    assert staged.path.path.read_bytes() == b"1234"
    assert len(staged.file_id) == 32
    assert fsync_calls
    assert_rejection(lambda: staged.write(b"x"), "STAGING_FILE_CLOSED")


def test_staging_write_rejects_non_bytes_without_partial_effect(layout):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)
    staged = policy.create_staging(selection.storage_id).create_file(max_bytes=8)

    assert staged.write(memoryview(b"abc")) == 3
    for value in ("text", 1, None, True):
        with pytest.raises(TypeError):
            staged.write(value)
    staged.close()
    assert staged.path.path.read_bytes() == b"abc"


def test_exclusive_creation_never_overwrites_a_colliding_file(layout, monkeypatch):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    tokens = iter(["a" * 32, "b" * 32])
    monkeypatch.setattr("backend.security.paths.secrets.token_hex", lambda _n: next(tokens))
    first = area.create_file(max_bytes=16)
    first.write(b"first")
    first.close()
    collisions = iter(["a" * 32, "b" * 32])
    monkeypatch.setattr("backend.security.paths.secrets.token_hex", lambda _n: next(collisions))

    second = area.create_file(max_bytes=16)
    second.write(b"second")
    second.close()

    assert second.file_id == "b" * 32
    assert first.path.path.read_bytes() == b"first"
    assert second.path.path.read_bytes() == b"second"


def test_exclusive_collision_race_rechecks_for_reparse(layout, monkeypatch):
    policy, root, _, _, outside, canary = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    colliding_id = "a" * 32
    tokens = iter([colliding_id, "b" * 32])
    monkeypatch.setattr("backend.security.paths.secrets.token_hex", lambda _n: next(tokens))
    real_open = os.open

    def racing_open(path, flags, mode):
        if Path(path).name == colliding_id:
            make_junction(Path(path), outside)
            raise FileExistsError
        return real_open(path, flags, mode)

    monkeypatch.setattr(os, "open", racing_open)

    assert_rejection(lambda: area.create_file(max_bytes=4), "REPARSE_POINT_REJECTED")
    assert not (area.path.path / ("b" * 32)).exists()
    assert canary.read_bytes() == b"outside-canary"
    assert list(outside.iterdir()) == [canary]


def test_concurrent_writes_cannot_cross_the_file_bound(layout, monkeypatch):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)
    staged = policy.create_staging(selection.storage_id).create_file(max_bytes=5)
    start = threading.Barrier(3)
    real_write = os.write

    def slow_write(descriptor, data):
        time.sleep(0.1)
        return real_write(descriptor, data)

    monkeypatch.setattr(os, "write", slow_write)

    def write_all():
        start.wait(timeout=5)
        try:
            return staged.write(b"12345")
        except PathRejection as rejection:
            return rejection

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(write_all) for _ in range(2)]
        start.wait(timeout=5)
        results = [future.result(timeout=10) for future in futures]
    staged.close()

    assert sum(result == 5 for result in results) == 1
    rejections = [result for result in results if isinstance(result, PathRejection)]
    assert len(rejections) == 1
    assert rejections[0].code == "STAGING_FILE_TOO_LARGE"
    assert staged.bytes_written == 5
    assert staged.path.path.read_bytes() == b"12345"


def test_cancellation_stops_write_and_explicit_cleanup_removes_only_owned_staging(layout):
    policy, root, _, _, outside, canary = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    staged = area.create_file(max_bytes=8)
    staged.write(b"ok")
    staged.fsync()

    assert_rejection(lambda: staged.write(b"bad", cancelled=lambda: True), "OPERATION_CANCELLED")
    staged.close()
    assert staged.path.path.read_bytes() == b"ok"

    policy.cleanup_staging(
        selection.storage_id,
        area.operation_id,
        area.path,
        confirmed=True,
    )

    assert area.cleaned
    assert not area.path.path.exists()
    assert (root / "staging").is_dir()
    assert canary.read_bytes() == b"outside-canary"
    assert list(outside.iterdir()) == [canary]


def test_cleanup_requires_confirmation_exact_identity_and_resolved_path(layout):
    policy, root, _, _, _, canary = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    staged = area.create_file(max_bytes=4)
    staged.write(b"data")
    staged.close()
    other = policy.create_staging(selection.storage_id)

    calls = [
        lambda: policy.cleanup_staging(
            selection.storage_id, area.operation_id, area.path, confirmed=False
        ),
        lambda: policy.cleanup_staging(
            selection.storage_id, area.operation_id, area.path, confirmed=1
        ),
        lambda: policy.cleanup_staging("0" * 32, area.operation_id, area.path, confirmed=True),
        lambda: policy.cleanup_staging(
            selection.storage_id, other.operation_id, area.path, confirmed=True
        ),
        lambda: policy.cleanup_staging(selection.storage_id, "../x", area.path, confirmed=True),
        lambda: policy.cleanup_staging(
            selection.storage_id, area.operation_id, str(area.path.path), confirmed=True
        ),
        lambda: policy.cleanup_staging(
            selection.storage_id,
            area.operation_id,
            replace(area.path, path=root),
            confirmed=True,
        ),
        lambda: policy.cleanup_staging(
            selection.storage_id,
            area.operation_id,
            replace(area.path, path=Path(str(area.path.path).swapcase())),
            confirmed=True,
        ),
    ]
    expected = [
        "CLEANUP_CONFIRMATION_REQUIRED",
        "CLEANUP_CONFIRMATION_REQUIRED",
        "STORAGE_ID_UNKNOWN",
        "STAGING_PATH_MISMATCH",
        "PATH_UNSAFE",
        "PATH_UNSAFE",
        "STAGING_PATH_MISMATCH",
        "STAGING_PATH_MISMATCH",
    ]
    for call, code in zip(calls, expected, strict=True):
        assert_rejection(call, code)
        assert staged.path.path.read_bytes() == b"data"
        assert canary.read_bytes() == b"outside-canary"


def test_cleanup_rejects_open_owned_files(layout):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    staged = area.create_file(max_bytes=4)

    assert_rejection(
        lambda: policy.cleanup_staging(
            selection.storage_id, area.operation_id, area.path, confirmed=True
        ),
        "STAGING_FILE_OPEN",
    )
    staged.close()
    policy.cleanup_staging(selection.storage_id, area.operation_id, area.path, confirmed=True)
    assert area.cleaned


def test_unknown_entry_prevents_partial_cleanup_and_never_deletes_parent(layout):
    policy, root, _, _, _, canary = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    owned = area.create_file(max_bytes=4)
    owned.write(b"safe")
    owned.close()
    unknown = area.path.path / "unknown.txt"
    unknown.write_bytes(b"unknown-canary")

    assert_rejection(
        lambda: policy.cleanup_staging(
            selection.storage_id, area.operation_id, area.path, confirmed=True
        ),
        "STAGING_UNKNOWN_ENTRY",
    )

    assert owned.path.path.read_bytes() == b"safe"
    assert unknown.read_bytes() == b"unknown-canary"
    assert area.path.path.is_dir()
    assert (root / "staging").is_dir()
    assert canary.read_bytes() == b"outside-canary"
    unknown.unlink()
    policy.cleanup_staging(selection.storage_id, area.operation_id, area.path, confirmed=True)
    assert not area.path.path.exists()
    assert (root / "staging").is_dir()


def test_unknown_subdirectory_prevents_recursive_or_parent_fallback(layout):
    policy, root, _, _, _, canary = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    nested = area.path.path / "nested"
    nested.mkdir()
    nested_canary = nested / "canary.txt"
    nested_canary.write_bytes(b"nested-canary")

    assert_rejection(
        lambda: policy.cleanup_staging(
            selection.storage_id, area.operation_id, area.path, confirmed=True
        ),
        "STAGING_UNKNOWN_ENTRY",
    )
    assert nested_canary.read_bytes() == b"nested-canary"
    assert canary.read_bytes() == b"outside-canary"


def test_hard_linked_destructive_target_is_rejected_and_outside_alias_survives(layout):
    policy, root, _, _, outside, _ = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    staged = area.create_file(max_bytes=8)
    staged.write(b"shared")
    staged.close()
    alias = outside / "staged-hard-link"
    os.link(staged.path.path, alias)

    assert_rejection(
        lambda: policy.cleanup_staging(
            selection.storage_id, area.operation_id, area.path, confirmed=True
        ),
        "HARD_LINK_REJECTED",
    )
    assert alias.read_bytes() == b"shared"
    assert staged.path.path.read_bytes() == b"shared"


def test_operation_junction_cleanup_cannot_delete_outside_canary(layout):
    policy, root, _, _, outside, canary = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    staged = area.create_file(max_bytes=4)
    staged.close()
    original = area.path.path.with_name("original-operation")
    area.path.path.rename(original)
    make_junction(area.path.path, outside)

    assert_rejection(
        lambda: policy.cleanup_staging(
            selection.storage_id, area.operation_id, area.path, confirmed=True
        ),
        "REPARSE_POINT_REJECTED",
    )
    assert canary.read_bytes() == b"outside-canary"
    assert list(outside.iterdir()) == [canary]


def test_file_symlink_cleanup_is_rejected_without_touching_link_target(layout):
    policy, root, _, _, _, canary = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    staged = area.create_file(max_bytes=4)
    staged.close()
    original = staged.path.path.with_name("original-file")
    staged.path.path.rename(original)
    make_symlink(staged.path.path, canary, directory=False)

    assert_rejection(
        lambda: policy.cleanup_staging(
            selection.storage_id, area.operation_id, area.path, confirmed=True
        ),
        "REPARSE_POINT_REJECTED",
    )
    assert canary.read_bytes() == b"outside-canary"
    assert original.exists()


def test_root_change_with_active_staging_is_rejected_without_moving_it(layout):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    new_root = root.parent / "new-root"

    assert_rejection(
        lambda: policy.select_root(
            new_root,
            authenticated=True,
            confirmation=RootChangeConfirmation(str(selection.path), str(new_root)),
        ),
        "STAGING_ACTIVE",
    )
    assert area.path.path.is_dir()
    assert not new_root.exists()


def test_root_change_rebinds_temporary_measurement_before_selection(layout, monkeypatch):
    policy, root, _, _, _, _ = layout
    old_usage = SimpleNamespace(total=100 * 1024**3, free=50 * 1024**3)
    low_usage = SimpleNamespace(total=100 * 1024**3, free=0)

    def fake_disk_usage(path):
        if str(path) == str(root):
            return old_usage
        return low_usage

    monkeypatch.setattr("backend.security.paths.shutil.disk_usage", fake_disk_usage)
    selection = select(policy, root)
    new_root = root.parent / "new-low-space-root"
    confirmation = RootChangeConfirmation(str(selection.path), str(new_root))
    assert_rejection(
        lambda: policy.select_root(new_root, authenticated=True, confirmation=confirmation),
        "INSUFFICIENT_DISK_SPACE",
    )
    assert policy.selected_root == selection
    assert not new_root.exists()


def test_cleanup_rejects_a_regular_file_substitute_without_deleting_it(layout):
    policy, root, _, _, outside, _ = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    staged = area.create_file(max_bytes=8)
    staged.write(b"safe")
    staged.close()
    original = outside / "original-file"
    staged.path.path.rename(original)
    substitute = staged.path.path
    substitute.write_bytes(b"evil")

    assert_rejection(
        lambda: policy.cleanup_staging(
            selection.storage_id, area.operation_id, area.path, confirmed=True
        ),
        "STAGING_CHANGED",
    )
    assert substitute.read_bytes() == b"evil"
    assert original.read_bytes() == b"safe"


def test_second_unlink_failure_releases_only_processed_files(layout, monkeypatch):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    first = area.create_file(max_bytes=4)
    first.write(b"12")
    first.close()
    second = area.create_file(max_bytes=4)
    second.write(b"345")
    second.close()
    budget = policy._temporary_budget
    real_unlink = os.unlink

    def failing_unlink(path):
        if Path(path) == second.path.path:
            raise OSError("injected second-unlink failure")
        return real_unlink(path)

    real_scandir = os.scandir
    creation_order = {first.path.path.name: 0, second.path.path.name: 1}

    def ordered_scandir(path):
        if Path(path) != area.path.path:
            return real_scandir(path)
        entries = list(real_scandir(path))
        return iter(sorted(entries, key=lambda entry: creation_order[entry.name]))

    monkeypatch.setattr(os, "scandir", ordered_scandir)
    monkeypatch.setattr(os, "unlink", failing_unlink)
    assert_rejection(
        lambda: policy.cleanup_staging(
            selection.storage_id, area.operation_id, area.path, confirmed=True
        ),
        "STAGING_CLEANUP_FAILED",
    )
    assert budget.used_by(area.operation_id) == 3
    assert len(area._files) == 1
    assert not first.path.path.exists()
    assert second.path.path.read_bytes() == b"345"
    monkeypatch.setattr(os, "scandir", real_scandir)
    monkeypatch.setattr(os, "unlink", real_unlink)
    policy.cleanup_staging(
        selection.storage_id,
        area.operation_id,
        area.path,
        confirmed=True,
    )
    assert budget.used_by(area.operation_id) == 0
    assert area.cleaned


def test_rmdir_failure_preserves_exact_accounting_for_explicit_retry(layout, monkeypatch):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    staged = area.create_file(max_bytes=4)
    staged.write(b"data")
    staged.close()
    budget = policy._temporary_budget
    original_rmdir = Path.rmdir
    failed = []

    def failing_rmdir(path):
        if path == area.path.path and not failed:
            failed.append(True)
            raise OSError("injected rmdir failure")
        return original_rmdir(path)

    monkeypatch.setattr(Path, "rmdir", failing_rmdir)
    assert_rejection(
        lambda: policy.cleanup_staging(
            selection.storage_id, area.operation_id, area.path, confirmed=True
        ),
        "STAGING_CLEANUP_FAILED",
    )
    assert budget.used_by(area.operation_id) == 0
    assert not area.cleaned
    monkeypatch.setattr(Path, "rmdir", original_rmdir)
    policy.cleanup_staging(
        selection.storage_id,
        area.operation_id,
        area.path,
        confirmed=True,
    )
    assert area.cleaned


def test_post_open_validation_failure_rolls_back_the_exact_new_file(layout, monkeypatch):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)

    def reject_post_open(*_args, **_kwargs):
        raise PathRejection(409, "STAGING_CHANGED")

    monkeypatch.setattr(PathPolicy, "_check_regular_file", reject_post_open)
    assert_rejection(lambda: area.create_file(max_bytes=4), "STAGING_CHANGED")
    assert list(area.path.path.iterdir()) == []
    policy.cleanup_staging(
        selection.storage_id,
        area.operation_id,
        area.path,
        confirmed=True,
    )
    assert area.cleaned


def test_empty_staging_writes_are_noops_with_unchanged_accounting(layout):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    staged = area.create_file(max_bytes=4)
    assert staged.write(b"") == 0
    assert staged.write(memoryview(b"")) == 0
    assert staged.bytes_written == 0
    assert policy._temporary_budget.used_by(area.operation_id) == 0
    staged.close()


def test_partial_cancellation_releases_only_unwritten_reservation(layout):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)
    area = policy.create_staging(selection.storage_id)
    staged = area.create_file(max_bytes=100 * 1024)
    probes = []

    def cancelled():
        probes.append(True)
        return len(probes) >= 3

    with pytest.raises(PathRejection) as caught:
        staged.write(b"x" * (70 * 1024), cancelled=cancelled)
    assert caught.value.code == "OPERATION_CANCELLED"
    assert staged.bytes_written == 64 * 1024
    assert policy._temporary_budget.used_by(area.operation_id) == 64 * 1024
    staged.close()


def test_root_replaced_by_an_ordinary_directory_fails_identity_check(layout):
    policy, root, _, _, _, _ = layout
    selection = select(policy, root)
    opaque_id = policy.create_storage_id(selection.storage_id, StoragePurpose.WORLD)
    moved = root.with_name("original-application")
    root.rename(moved)
    root.mkdir()

    assert_rejection(
        lambda: policy.resolve(selection.storage_id, opaque_id, StoragePurpose.WORLD),
        "DATA_ROOT_CHANGED",
    )
