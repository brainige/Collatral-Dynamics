"""Windows-only opaque storage paths and narrowly owned private staging.

Path resolution, opening, and deletion are separate operations on Windows. The
resolve/check/open/delete sequence is not atomic against a malicious same-user
process. The selected root must therefore be owner-controlled; these checks do
not claim to isolate storage from malware already running as that user.
"""

from __future__ import annotations

import ctypes
import ntpath
import os
import re
import secrets
import shutil
import stat
import threading
from collections.abc import Callable, Iterable
from ctypes import wintypes
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import Protocol

from backend.security.resources import ResourceRejection, TemporaryBudget
from backend.security.windows_acl import WindowsAclError, WindowsAclProbe

DRIVE_FIXED = 3
DRIVE_REMOTE = 4
FILE_PERSISTENT_ACLS = 0x08
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
MAX_STAGING_FILE_BYTES = 2 * 1024**3

_SAFE_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_OPAQUE_ID = re.compile(r"[0-9a-f]{32}")
_DRIVE_ABSOLUTE = re.compile(r"[A-Za-z]:[\\/]")
_VOLUME_ROOT = re.compile(r"[A-Za-z]:[\\/]")
_STAGING_DIRECTORY = "staging"
_WRITE_CHUNK = 64 * 1024
_ID_ATTEMPTS = 16


class PathRejection(ValueError):
    """A stable public status/code pair which never includes a supplied path."""

    def __init__(self, status: int, code: str) -> None:
        if isinstance(status, bool) or not isinstance(status, int) or not 400 <= status <= 599:
            raise ValueError("Rejection status must be an HTTP error status")
        if not isinstance(code, str) or _SAFE_CODE.fullmatch(code) is None:
            raise ValueError("Rejection code must be a stable uppercase code")
        super().__init__(code)
        self.status = status
        self.code = code


def _budget_charge(budget: TemporaryBudget, operation_id: str, byte_count: int) -> None:
    try:
        budget.charge(operation_id, byte_count)
    except ResourceRejection as rejection:
        raise PathRejection(rejection.status, rejection.code) from None


def _budget_check(budget: TemporaryBudget, byte_count: int = 0) -> None:
    try:
        budget.check_free_space(byte_count)
    except ResourceRejection as rejection:
        raise PathRejection(rejection.status, rejection.code) from None


class StoragePurpose(StrEnum):
    WORLD = "worlds"
    CHECKPOINT = "checkpoints"
    ATTACHMENT = "attachments"
    IMPORT = "imports"
    EXPORT = "exports"


@dataclass(frozen=True)
class VolumeFacts:
    volume_root: str
    drive_type: int
    filesystem_flags: int


class VolumeProbe(Protocol):
    def inspect(self, path: str) -> VolumeFacts: ...


class WindowsVolumeProbe:
    """Read the containing volume with GetVolumePathNameW and GetDriveTypeW."""

    def inspect(self, path: str) -> VolumeFacts:
        if os.name != "nt":
            raise PathRejection(400, "DATA_ROOT_UNSUPPORTED")
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            get_volume_path = kernel32.GetVolumePathNameW
            get_volume_path.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
            get_volume_path.restype = wintypes.BOOL
            get_drive_type = kernel32.GetDriveTypeW
            get_drive_type.argtypes = [wintypes.LPCWSTR]
            get_drive_type.restype = wintypes.UINT
            get_volume_information = kernel32.GetVolumeInformationW
            get_volume_information.argtypes = [
                wintypes.LPCWSTR,
                wintypes.LPWSTR,
                wintypes.DWORD,
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(wintypes.DWORD),
                ctypes.POINTER(wintypes.DWORD),
                wintypes.LPWSTR,
                wintypes.DWORD,
            ]
            get_volume_information.restype = wintypes.BOOL
            buffer = ctypes.create_unicode_buffer(1024)
            if not get_volume_path(path, buffer, len(buffer)):
                raise PathRejection(400, "DATA_ROOT_UNSUPPORTED")
            volume_root = buffer.value
            filesystem_flags = wintypes.DWORD()
            if not get_volume_information(
                volume_root,
                None,
                0,
                None,
                None,
                ctypes.byref(filesystem_flags),
                None,
                0,
            ):
                raise PathRejection(400, "DATA_ROOT_UNSUPPORTED")
            return VolumeFacts(
                volume_root,
                get_drive_type(volume_root),
                filesystem_flags.value,
            )
        except PathRejection:
            raise
        except AttributeError, OSError, TypeError, ValueError:
            raise PathRejection(400, "DATA_ROOT_UNSUPPORTED") from None


@dataclass(frozen=True)
class RootSelection:
    storage_id: str
    path: Path


@dataclass(frozen=True)
class RootChangeConfirmation:
    """Exact displayed old and new values; no copy or migration is implied."""

    old_root: str
    new_root: str


@dataclass(frozen=True)
class SafePath:
    path: Path
    storage_id: str
    opaque_id: str
    purpose: StoragePurpose | str
    _owner: object = field(repr=False, compare=False)


class PathPolicy:
    """Own the selected root and all opaque-ID mappings beneath it.

    Windows resolve/check/open/delete is not atomic against a malicious
    same-user process. Every use repeats containment, strict-resolution, and
    reparse checks, but callers must not describe those separate steps as a
    race-safe filesystem transaction.
    """

    def __init__(
        self,
        repository_roots: Iterable[str | os.PathLike[str]],
        *,
        volume_probe: VolumeProbe | None = None,
        temporary_budget: TemporaryBudget | None = None,
        acl_probe: WindowsAclProbe | None = None,
    ) -> None:
        if isinstance(repository_roots, (str, bytes, os.PathLike)):
            raise ValueError("Repository roots must be an iterable of explicit paths")
        roots = tuple(repository_roots)
        if len(roots) != 2:
            raise ValueError("Exactly two explicit repository roots are required")
        self._volume_probe = volume_probe or WindowsVolumeProbe()
        self._temporary_budget = temporary_budget
        self._acl_probe = acl_probe or WindowsAclProbe()
        prepared = tuple(self._prepare_repository_root(root) for root in roots)
        if len(set(prepared)) != 2:
            raise ValueError("Main and worktree repository roots must be distinct")
        self._repository_roots = prepared
        self._lock = threading.RLock()
        self._owner = object()
        self._selection: RootSelection | None = None
        self._root_identity: tuple[int, int] | None = None
        self._opaque_ids: set[tuple[StoragePurpose, str]] = set()
        self._areas: dict[tuple[str, str], StagingArea] = {}

    @property
    def selected_root(self) -> RootSelection | None:
        return self._selection

    def select_root(
        self,
        root: str | os.PathLike[str],
        *,
        authenticated: bool,
        confirmation: RootChangeConfirmation | None = None,
    ) -> RootSelection:
        """Select an authenticated fixed-local root, never a repository ancestor."""
        if authenticated is not True:
            raise PathRejection(403, "AUTHENTICATION_REQUIRED")
        candidate, raw_root = self._root_input(root)
        with self._lock:
            if self._selection is None:
                if confirmation is not None:
                    raise PathRejection(409, "ROOT_CONFIRMATION_MISMATCH")
            else:
                if confirmation is None:
                    raise PathRejection(409, "ROOT_CONFIRMATION_REQUIRED")
                if not isinstance(confirmation, RootChangeConfirmation):
                    raise PathRejection(409, "ROOT_CONFIRMATION_MISMATCH")
                if (
                    confirmation.old_root != str(self._selection.path)
                    or confirmation.new_root != raw_root
                ):
                    raise PathRejection(409, "ROOT_CONFIRMATION_MISMATCH")
                if any(not area.cleaned for area in self._areas.values()):
                    raise PathRejection(409, "STAGING_ACTIVE")
            self._repository_roots = tuple(
                self._prepare_repository_root(repository) for repository in self._repository_roots
            )
            self._reject_repository_ancestry(candidate)
            self._check_fixed_volume(candidate)
            if self._temporary_budget is not None:
                self._temporary_budget.rebind(lambda: self._measure_disk(candidate))
                _budget_check(self._temporary_budget)
            checked = self._selected_root_directory(candidate)
            self._reject_repository_ancestry(checked)
            if self._temporary_budget is None:
                self._temporary_budget = TemporaryBudget(lambda: self._measure_disk(checked))
            else:
                self._temporary_budget.rebind(lambda: self._measure_disk(checked))
            identity = self._file_identity(checked)
            previous_id = self._selection.storage_id if self._selection is not None else None
            storage_id = self._fresh_root_id(previous_id)
            selection = RootSelection(storage_id, checked)
            self._selection = selection
            self._root_identity = identity
            self._opaque_ids = set()
            self._areas = {}
            return selection

    def create_storage_id(
        self,
        storage_id: str,
        purpose: StoragePurpose | str,
    ) -> str:
        """Generate and register an opaque ID; callers cannot choose its value."""
        with self._lock:
            selection = self._require_selection(storage_id)
            exact_purpose = self._purpose(purpose)
            root = self._checked_root(selection)
            purpose_path = root / exact_purpose.value
            directory = self._private_directory(
                purpose_path,
                create=self._lstat(purpose_path) is None,
            )
            self._require_containment(directory, root)
            for _ in range(_ID_ATTEMPTS):
                opaque_id = self._generated_id()
                key = (exact_purpose, opaque_id)
                if key in self._opaque_ids:
                    continue
                if self._id_is_unavailable(directory, opaque_id):
                    continue
                self._opaque_ids.add(key)
                return opaque_id
            raise PathRejection(409, "OPAQUE_ID_COLLISION")

    def resolve(
        self,
        storage_id: str,
        opaque_id: str,
        purpose: StoragePurpose | str,
    ) -> SafePath:
        """Map only a previously generated ID to its exact purpose directory."""
        with self._lock:
            selection = self._require_selection(storage_id)
            exact_id = self._opaque(opaque_id)
            exact_purpose = self._purpose(purpose)
            if (exact_purpose, exact_id) not in self._opaque_ids:
                raise PathRejection(404, "OPAQUE_ID_UNKNOWN")
            root = self._checked_root(selection)
            purpose_path = root / exact_purpose.value
            directory = self._private_directory(
                purpose_path,
                create=self._lstat(purpose_path) is None,
            )
            self._require_containment(directory, root)
            self._reject_case_collision(directory, exact_id)
            candidate = directory / exact_id
            checked = self._check_file_or_directory(candidate, allow_missing=True)
            self._require_containment(checked, root)
            return SafePath(checked, storage_id, exact_id, exact_purpose, self._owner)

    def create_staging(self, storage_id: str) -> StagingArea:
        """Create a fresh opaque operation directory under the selected root."""
        with self._lock:
            selection = self._require_selection(storage_id)
            root = self._checked_root(selection)
            staging_candidate = root / _STAGING_DIRECTORY
            staging_root = self._private_directory(
                staging_candidate,
                create=self._lstat(staging_candidate) is None,
            )
            self._require_containment(staging_root, root)
            for _ in range(_ID_ATTEMPTS):
                operation_id = self._generated_id()
                if (storage_id, operation_id) in self._areas:
                    continue
                if self._id_is_unavailable(staging_root, operation_id):
                    continue
                candidate = staging_root / operation_id
                try:
                    checked = self._private_directory(candidate, create=True)
                except PathRejection as rejection:
                    if rejection.code != "ACL_ALREADY_EXISTS":
                        raise
                    self._id_is_unavailable(staging_root, operation_id)
                    continue
                self._require_containment(checked, root)
                safe = SafePath(checked, storage_id, operation_id, _STAGING_DIRECTORY, self._owner)
                area = StagingArea(self, safe)
                self._areas[(storage_id, operation_id)] = area
                return area
            raise PathRejection(409, "STAGING_ID_COLLISION")

    def cleanup_staging(
        self,
        storage_id: str,
        operation_id: str,
        resolved_path: SafePath,
        *,
        confirmed: bool,
    ) -> None:
        """Delete only files owned by one confirmed staging operation.

        There is deliberately no general path deletion API. Unknown entries,
        links, hard links, open files, and path/identity mismatches fail closed.
        """
        if confirmed is not True:
            raise PathRejection(409, "CLEANUP_CONFIRMATION_REQUIRED")
        with self._lock:
            selection = self._require_selection(storage_id)
            exact_operation = self._opaque(operation_id)
            if not isinstance(resolved_path, SafePath):
                raise PathRejection(400, "PATH_UNSAFE")
            key = (storage_id, exact_operation)
            area = self._areas.get(key)
            if area is None or area.cleaned:
                raise PathRejection(403, "STAGING_OWNERSHIP_MISMATCH")
            if area._recovery:
                raise PathRejection(409, "STAGING_RECOVERY_REQUIRED")
            if (
                resolved_path._owner is not self._owner
                or resolved_path.storage_id != storage_id
                or resolved_path.opaque_id != exact_operation
                or resolved_path.purpose != _STAGING_DIRECTORY
                or str(resolved_path.path) != str(area.path.path)
            ):
                raise PathRejection(409, "STAGING_PATH_MISMATCH")
            try:
                relative = area.path.path.relative_to(selection.path)
            except ValueError:
                raise PathRejection(409, "STAGING_PATH_MISMATCH") from None
            if relative.parts != (_STAGING_DIRECTORY, exact_operation):
                raise PathRejection(409, "STAGING_PATH_MISMATCH")
            root = self._checked_root(selection)
            operation_path = self._ensure_directory(area.path.path, create=False)
            self._require_containment(operation_path, root)
            self._inspect_private_directory(operation_path)
            if any(not staged.closed for staged in area._files.values()):
                raise PathRejection(409, "STAGING_FILE_OPEN")

            try:
                entries = list(os.scandir(operation_path))
            except OSError:
                raise PathRejection(409, "STAGING_CLEANUP_FAILED") from None
            owned_names = set(area._files)
            for entry in entries:
                try:
                    info = entry.stat(follow_symlinks=False)
                except OSError:
                    raise PathRejection(409, "STAGING_CLEANUP_FAILED") from None
                self._reject_reparse(info)
                if entry.name not in owned_names:
                    raise PathRejection(409, "STAGING_UNKNOWN_ENTRY")

            identities: dict[Path, tuple[int, int, int, int]] = {}
            for entry in entries:
                file_path = operation_path / entry.name
                checked = self._check_regular_file(file_path, allow_missing=False)
                info = self._lstat(checked)
                if info is None:
                    raise PathRejection(409, "STAGING_CLEANUP_FAILED")
                staged = area._files[entry.name]
                if self._identity_from_stat(info) != staged._identity:
                    raise PathRejection(409, "STAGING_CHANGED")
                identities[checked] = (
                    *staged._identity,
                    info.st_size,
                    info.st_mtime_ns,
                )

            # All entries are validated before the first unlink. A same-user race
            # can still intervene; deletion never falls back to a parent path.
            budget = self._temporary_budget
            if budget is None:
                raise PathRejection(409, "DATA_ROOT_REQUIRED")
            for file_path, identity in identities.items():
                checked = self._check_regular_file(file_path, allow_missing=False)
                info = self._lstat(checked)
                if (
                    info is None
                    or (*self._identity_from_stat(info), info.st_size, info.st_mtime_ns) != identity
                ):
                    raise PathRejection(409, "STAGING_CHANGED")
                try:
                    os.unlink(checked)
                except OSError:
                    raise PathRejection(409, "STAGING_CLEANUP_FAILED") from None
                staged = area._files[file_path.name]
                charged = staged.bytes_written
                if charged > 0:
                    budget.release(exact_operation, charged)
                del area._files[file_path.name]
            if budget.used_by(exact_operation) != 0:
                raise PathRejection(409, "STAGING_CHANGED")
            try:
                operation_path.rmdir()
            except OSError:
                raise PathRejection(409, "STAGING_CLEANUP_FAILED") from None
            area._cleaned = True
            del self._areas[key]

    def _prepare_repository_root(self, root: str | os.PathLike[str]) -> Path:
        candidate, _ = self._root_input(root)
        return self._ensure_directory(candidate, create=False)

    def _root_input(self, root: str | os.PathLike[str]) -> tuple[Path, str]:
        if os.name != "nt":
            raise PathRejection(400, "DATA_ROOT_UNSUPPORTED")
        try:
            raw = os.fspath(root)
        except TypeError:
            raise PathRejection(400, "DATA_ROOT_UNSUPPORTED") from None
        if not isinstance(raw, str) or _DRIVE_ABSOLUTE.match(raw) is None:
            raise PathRejection(400, "DATA_ROOT_UNSUPPORTED")
        drive, tail = ntpath.splitdrive(raw)
        if len(drive) != 2 or not tail or tail in {"\\", "/"}:
            raise PathRejection(400, "DATA_ROOT_UNSUPPORTED")
        components = re.split(r"[\\/]+", tail.lstrip("\\/"))
        if not components or any(not component for component in components):
            raise PathRejection(400, "DATA_ROOT_UNSUPPORTED")
        if re.search(r"[\\/]{2}", tail.lstrip("\\/")):
            raise PathRejection(400, "DATA_ROOT_UNSUPPORTED")
        for component in components:
            if (
                component in {".", ".."}
                or component[-1:] in {".", " "}
                or ":" in component
                or any(
                    ord(character) < 32 or 127 <= ord(character) <= 159 for character in component
                )
                or ntpath.isreserved(component)
            ):
                raise PathRejection(400, "DATA_ROOT_UNSUPPORTED")
        try:
            return Path(raw), raw
        except TypeError, ValueError, OSError:
            raise PathRejection(400, "DATA_ROOT_UNSUPPORTED") from None

    @staticmethod
    def _measure_disk(path: Path) -> tuple[int, int]:
        current = path
        while not current.exists():
            current = current.parent
        usage = shutil.disk_usage(current)
        return usage.total, usage.free

    def _check_fixed_volume(self, candidate: Path) -> None:
        try:
            facts = self._volume_probe.inspect(str(candidate))
        except PathRejection:
            raise
        except OSError, TypeError, ValueError:
            raise PathRejection(400, "DATA_ROOT_UNSUPPORTED") from None
        if (
            not isinstance(facts, VolumeFacts)
            or not isinstance(facts.volume_root, str)
            or isinstance(facts.drive_type, bool)
            or not isinstance(facts.drive_type, int)
            or isinstance(facts.filesystem_flags, bool)
            or not isinstance(facts.filesystem_flags, int)
            or not facts.filesystem_flags & FILE_PERSISTENT_ACLS
            or _VOLUME_ROOT.fullmatch(facts.volume_root) is None
            or facts.drive_type != DRIVE_FIXED
            or facts.volume_root[0].casefold() != str(candidate.drive)[0].casefold()
        ):
            raise PathRejection(400, "DATA_ROOT_UNSUPPORTED")

    def _reject_repository_ancestry(self, candidate: Path) -> None:
        for repository in self._repository_roots:
            if self._paths_overlap(candidate, repository):
                raise PathRejection(400, "DATA_ROOT_UNSUPPORTED")

    @staticmethod
    def _paths_overlap(first: Path, second: Path) -> bool:
        left = ntpath.normcase(ntpath.normpath(str(first.absolute())))
        right = ntpath.normcase(ntpath.normpath(str(second.absolute())))
        try:
            common = ntpath.commonpath((left, right))
        except ValueError:
            return False
        return common in (left, right)

    def _checked_root(self, selection: RootSelection) -> Path:
        if self._selection != selection or self._root_identity is None:
            raise PathRejection(409, "DATA_ROOT_CHANGED")
        checked = self._ensure_directory(selection.path, create=False)
        if self._file_identity(checked) != self._root_identity:
            raise PathRejection(409, "DATA_ROOT_CHANGED")
        self._reject_repository_ancestry(checked)
        self._inspect_private_directory(checked)
        return checked

    def _require_selection(self, storage_id: str) -> RootSelection:
        if self._selection is None:
            raise PathRejection(409, "DATA_ROOT_REQUIRED")
        exact_id = self._opaque(storage_id)
        if exact_id != self._selection.storage_id:
            raise PathRejection(404, "STORAGE_ID_UNKNOWN")
        return self._selection

    @staticmethod
    def _purpose(purpose: StoragePurpose | str) -> StoragePurpose:
        if isinstance(purpose, StoragePurpose):
            return purpose
        if not isinstance(purpose, str):
            raise PathRejection(400, "PATH_UNSAFE")
        try:
            return StoragePurpose(purpose)
        except ValueError:
            raise PathRejection(400, "PATH_UNSAFE") from None

    @staticmethod
    def _opaque(value: object) -> str:
        if not isinstance(value, str) or _OPAQUE_ID.fullmatch(value) is None:
            raise PathRejection(400, "PATH_UNSAFE")
        return value

    @staticmethod
    def _generated_id() -> str:
        value = secrets.token_hex(16)
        if _OPAQUE_ID.fullmatch(value) is None:
            raise PathRejection(500, "OPAQUE_ID_GENERATION_FAILED")
        return value

    def _fresh_root_id(self, previous_id: str | None) -> str:
        for _ in range(_ID_ATTEMPTS):
            storage_id = self._generated_id()
            if storage_id != previous_id:
                return storage_id
        raise PathRejection(500, "OPAQUE_ID_GENERATION_FAILED")

    def _initialize_private_directory(self, path: Path) -> None:
        try:
            self._acl_probe.initialize_new_root(path)
        except WindowsAclError as error:
            raise PathRejection(409, error.code) from None
        except Exception:
            raise PathRejection(409, "ACL_OS_ERROR") from None

    def _inspect_private_directory(self, path: Path) -> None:
        try:
            self._acl_probe.inspect_current(path)
        except WindowsAclError as error:
            raise PathRejection(409, error.code) from None
        except Exception:
            raise PathRejection(409, "ACL_OS_ERROR") from None

    def _initialize_private_file(self, path: Path) -> int:
        try:
            return self._acl_probe.initialize_new_file(path)
        except WindowsAclError as error:
            raise PathRejection(409, error.code) from None
        except Exception:
            raise PathRejection(409, "ACL_OS_ERROR") from None

    def _private_directory(self, path: Path, *, create: bool) -> Path:
        if create:
            self._initialize_private_directory(path)
        checked = self._ensure_directory(path, create=False)
        self._inspect_private_directory(checked)
        return checked

    def _selected_root_directory(self, path: Path) -> Path:
        if not path.is_absolute() or not path.anchor:
            raise PathRejection(400, "PATH_UNSAFE")
        current = Path(path.anchor)
        self._check_component(current, directory=True)
        for component in path.parts[1:]:
            current = current / component
            if self._lstat(current) is None:
                self._initialize_private_directory(current)
            current = self._check_component(current, directory=True)
        self._inspect_private_directory(current)
        return current

    def _ensure_directory(self, path: Path, *, create: bool) -> Path:
        if not path.is_absolute() or not path.anchor:
            raise PathRejection(400, "PATH_UNSAFE")
        current = Path(path.anchor)
        self._check_component(current, directory=True)
        for component in path.parts[1:]:
            current = current / component
            info = self._lstat(current)
            if info is None:
                if not create:
                    raise PathRejection(400, "PATH_UNSAFE")
                try:
                    current.mkdir()
                except FileExistsError:
                    pass
                except OSError:
                    raise PathRejection(400, "PATH_UNSAFE") from None
            current = self._check_component(current, directory=True)
        return current

    def _check_file_or_directory(self, path: Path, *, allow_missing: bool) -> Path:
        parent = self._ensure_directory(path.parent, create=False)
        candidate = parent / path.name
        info = self._lstat(candidate)
        if info is None:
            if allow_missing:
                return candidate
            raise PathRejection(400, "PATH_UNSAFE")
        self._reject_reparse(info)
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise PathRejection(400, "PATH_UNSAFE")
        if stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
            raise PathRejection(409, "HARD_LINK_REJECTED")
        return self._strict_resolved(candidate)

    def _check_regular_file(self, path: Path, *, allow_missing: bool) -> Path:
        parent = self._ensure_directory(path.parent, create=False)
        candidate = parent / path.name
        info = self._lstat(candidate)
        if info is None:
            if allow_missing:
                return candidate
            raise PathRejection(400, "PATH_UNSAFE")
        self._reject_reparse(info)
        if not stat.S_ISREG(info.st_mode):
            raise PathRejection(400, "PATH_UNSAFE")
        if info.st_nlink != 1:
            raise PathRejection(409, "HARD_LINK_REJECTED")
        return self._strict_resolved(candidate)

    def _check_component(self, path: Path, *, directory: bool) -> Path:
        info = self._lstat(path)
        if info is None:
            raise PathRejection(400, "PATH_UNSAFE")
        self._reject_reparse(info)
        if directory and not stat.S_ISDIR(info.st_mode):
            raise PathRejection(400, "PATH_UNSAFE")
        return self._strict_resolved(path)

    @staticmethod
    def _lstat(path: Path) -> os.stat_result | None:
        try:
            return path.lstat()
        except FileNotFoundError:
            return None
        except OSError:
            raise PathRejection(400, "PATH_UNSAFE") from None

    @staticmethod
    def _strict_resolved(path: Path) -> Path:
        try:
            resolved = path.resolve(strict=True)
        except OSError:
            raise PathRejection(400, "PATH_UNSAFE") from None
        if ntpath.normcase(ntpath.normpath(str(resolved))) != ntpath.normcase(
            ntpath.normpath(str(path))
        ):
            raise PathRejection(400, "PATH_UNSAFE")
        return resolved

    @staticmethod
    def _reject_reparse(info: os.stat_result) -> None:
        attributes = getattr(info, "st_file_attributes", None)
        if attributes is None:
            raise PathRejection(400, "DATA_ROOT_UNSUPPORTED")
        if attributes & FILE_ATTRIBUTE_REPARSE_POINT:
            raise PathRejection(400, "REPARSE_POINT_REJECTED")

    @staticmethod
    def _reject_case_collision(directory: Path, name: str) -> None:
        try:
            entries = os.scandir(directory)
        except OSError:
            raise PathRejection(400, "PATH_UNSAFE") from None
        with entries:
            for entry in entries:
                if entry.name != name and entry.name.casefold() == name.casefold():
                    raise PathRejection(409, "CASE_COLLISION_REJECTED")

    def _id_is_unavailable(self, directory: Path, name: str) -> bool:
        try:
            self._reject_case_collision(directory, name)
        except PathRejection as rejection:
            if rejection.code == "CASE_COLLISION_REJECTED":
                return True
            raise
        candidate = directory / name
        info = self._lstat(candidate)
        if info is None:
            return False
        self._reject_reparse(info)
        if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
            raise PathRejection(400, "PATH_UNSAFE")
        if stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
            raise PathRejection(409, "HARD_LINK_REJECTED")
        return True

    @staticmethod
    def _require_containment(candidate: Path, root: Path) -> None:
        try:
            candidate.relative_to(root)
        except ValueError:
            raise PathRejection(400, "PATH_OUTSIDE_ROOT") from None

    @staticmethod
    def _identity_from_stat(info: os.stat_result) -> tuple[int, int]:
        return info.st_dev, info.st_ino

    def _file_identity(self, path: Path) -> tuple[int, int]:
        info = self._lstat(path)
        if info is None:
            raise PathRejection(400, "PATH_UNSAFE")
        return self._identity_from_stat(info)

    def _rollback_created_file(
        self,
        path: Path,
        identity: os.stat_result | None,
    ) -> bool:
        """Remove only the exact newly opened regular file, or require recovery."""
        if identity is None:
            return False
        try:
            current = self._lstat(path)
            if current is None:
                return True
            self._reject_reparse(current)
            if not stat.S_ISREG(current.st_mode) or current.st_nlink != 1:
                return False
            if self._identity_from_stat(current) != self._identity_from_stat(identity):
                return False
            os.unlink(path)
            return True
        except PathRejection, OSError:
            return False


class StagingArea:
    """One server-generated operation and the exact files it created."""

    def __init__(self, policy: PathPolicy, path: SafePath) -> None:
        self._policy = policy
        self._path = path
        self._files: dict[str, StagingFile] = {}
        self._recovery: dict[str, Path] = {}
        self._cleaned = False

    @property
    def storage_id(self) -> str:
        return self._path.storage_id

    @property
    def operation_id(self) -> str:
        return self._path.opaque_id

    @property
    def path(self) -> SafePath:
        return self._path

    @property
    def cleaned(self) -> bool:
        return self._cleaned

    def create_file(
        self,
        *,
        max_bytes: int,
        cancelled: Callable[[], bool] | None = None,
    ) -> StagingFile:
        """Exclusively create an opaque regular file with a hard byte bound."""
        if (
            isinstance(max_bytes, bool)
            or not isinstance(max_bytes, int)
            or not 1 <= max_bytes <= MAX_STAGING_FILE_BYTES
        ):
            raise ValueError(
                "Staging file limit must be a positive integer within the approved cap"
            )
        if cancelled is not None and not callable(cancelled):
            raise TypeError("Cancellation probe must be callable")
        with self._policy._lock:
            if (
                self._cleaned
                or self._recovery
                or self._policy._areas.get((self.storage_id, self.operation_id)) is not self
            ):
                raise PathRejection(409, "STAGING_CLEANED")
            selection = self._policy._require_selection(self.storage_id)
            root = self._policy._checked_root(selection)
            operation_path = self._policy._ensure_directory(self._path.path, create=False)
            self._policy._require_containment(operation_path, root)
            self._policy._inspect_private_directory(operation_path)
            _check_cancelled(cancelled)
            for _ in range(_ID_ATTEMPTS):
                file_id = self._policy._generated_id()
                if file_id in self._files:
                    continue
                if self._policy._id_is_unavailable(operation_path, file_id):
                    continue
                file_path = operation_path / file_id
                try:
                    descriptor = self._policy._initialize_private_file(file_path)
                except PathRejection as rejection:
                    if rejection.code != "ACL_ALREADY_EXISTS":
                        raise
                    self._policy._id_is_unavailable(operation_path, file_id)
                    continue
                info = None
                try:
                    info = os.fstat(descriptor)
                    self._policy._reject_reparse(info)
                    if not stat.S_ISREG(info.st_mode):
                        raise PathRejection(400, "PATH_UNSAFE")
                    if info.st_nlink != 1:
                        raise PathRejection(409, "HARD_LINK_REJECTED")
                    checked = self._policy._check_regular_file(file_path, allow_missing=False)
                    if self._policy._file_identity(checked) != self._policy._identity_from_stat(
                        info
                    ):
                        raise PathRejection(409, "STAGING_CHANGED")
                except Exception:
                    os.close(descriptor)
                    if not self._policy._rollback_created_file(file_path, info):
                        self._recovery[file_id] = file_path
                    raise
                safe = SafePath(
                    checked, self.storage_id, file_id, _STAGING_DIRECTORY, self._policy._owner
                )
                staged = StagingFile(
                    descriptor,
                    safe,
                    max_bytes,
                    cancelled,
                    self.operation_id,
                    self._policy,
                    self._policy._identity_from_stat(info),
                )
                self._files[file_id] = staged
                return staged
            raise PathRejection(409, "STAGING_ID_COLLISION")


class StagingFile:
    """An unbuffered exclusive staging file; closing never publishes or deletes it."""

    def __init__(
        self,
        descriptor: int,
        path: SafePath,
        max_bytes: int,
        cancelled: Callable[[], bool] | None,
        operation_id: str,
        policy: PathPolicy,
        identity: tuple[int, int],
    ) -> None:
        self._descriptor: int | None = descriptor
        self._path = path
        self._max_bytes = max_bytes
        self._cancelled = cancelled
        self._operation_id = operation_id
        self._policy = policy
        self._identity = identity
        self._bytes_written = 0
        self._lock = threading.Lock()

    @property
    def file_id(self) -> str:
        return self._path.opaque_id

    @property
    def path(self) -> SafePath:
        return self._path

    @property
    def bytes_written(self) -> int:
        with self._lock:
            return self._bytes_written

    @property
    def closed(self) -> bool:
        with self._lock:
            return self._descriptor is None

    def write(
        self,
        data: bytes | bytearray | memoryview,
        *,
        cancelled: Callable[[], bool] | None = None,
    ) -> int:
        with self._lock:
            descriptor = self._require_open()
            try:
                view = memoryview(data).cast("B")
            except TypeError, ValueError:
                raise TypeError("Staging writes require a contiguous bytes-like value") from None
            probe = cancelled if cancelled is not None else self._cancelled
            if probe is not None and not callable(probe):
                raise TypeError("Cancellation probe must be callable")
            _check_cancelled(probe)
            if view.nbytes > self._max_bytes - self._bytes_written:
                raise PathRejection(413, "STAGING_FILE_TOO_LARGE")
            initial_size = view.nbytes
            offset = 0
            selection = self._policy._require_selection(self._path.storage_id)
            self._policy._checked_root(selection)
            budget = self._policy._temporary_budget
            if budget is None:
                raise PathRejection(409, "DATA_ROOT_REQUIRED")
            if view.nbytes == 0:
                return 0
            _budget_charge(budget, self._operation_id, view.nbytes)
            try:
                while offset < view.nbytes:
                    _check_cancelled(probe)
                    chunk = view[offset : offset + _WRITE_CHUNK]
                    try:
                        written = os.write(descriptor, chunk)
                    except OSError:
                        raise PathRejection(409, "STAGING_WRITE_FAILED") from None
                    if written < 1:
                        raise PathRejection(409, "STAGING_WRITE_FAILED")
                    offset += written
                    self._bytes_written += written
                return initial_size
            except BaseException:
                remaining = view.nbytes - offset
                if remaining > 0:
                    budget.release(self._operation_id, remaining)
                raise

    def fsync(self, *, cancelled: Callable[[], bool] | None = None) -> None:
        with self._lock:
            descriptor = self._require_open()
            probe = cancelled if cancelled is not None else self._cancelled
            if probe is not None and not callable(probe):
                raise TypeError("Cancellation probe must be callable")
            _check_cancelled(probe)
            try:
                os.fsync(descriptor)
            except OSError:
                raise PathRejection(409, "STAGING_WRITE_FAILED") from None

    def close(self) -> None:
        with self._lock:
            descriptor = self._descriptor
            if descriptor is None:
                return
            self._descriptor = None
            try:
                os.close(descriptor)
            except OSError:
                raise PathRejection(409, "STAGING_WRITE_FAILED") from None

    def _require_open(self) -> int:
        if self._descriptor is None:
            raise PathRejection(409, "STAGING_FILE_CLOSED")
        return self._descriptor

    def __enter__(self) -> StagingFile:
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> None:
        self.close()


def _check_cancelled(probe: Callable[[], bool] | None) -> None:
    if probe is not None and probe():
        raise PathRejection(409, "OPERATION_CANCELLED")
