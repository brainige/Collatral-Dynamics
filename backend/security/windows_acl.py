"""Fail-closed Windows ACL checks for dedicated application directories.

``initialize_new_root`` is the only mutating operation: it creates a previously
 absent directory with an explicit protected DACL. ``inspect_current`` never
repairs or weakens an existing directory. The caller remains responsible for
path containment, fixed-volume policy, and ancestor reparse-point checks; these
separate filesystem operations are not atomic against a malicious same-user
process.

Microsoft API references:
- https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createdirectoryw
- https://learn.microsoft.com/en-us/windows/win32/api/aclapi/nf-aclapi-getnamedsecurityinfow
- https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-addaccessallowedace
- https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-accesscheck
- https://learn.microsoft.com/en-us/windows/win32/api/securitybaseapi/nf-securitybaseapi-gettokeninformation
"""

from __future__ import annotations

import ctypes
import os
import re
import stat
from ctypes import wintypes
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Protocol

FILE_DELETE_CHILD = 0x0040
FILE_ALL_ACCESS = 0x1F01FF
FILE_GENERIC_READ = 0x120089
FILE_GENERIC_WRITE = 0x120116
FILE_GENERIC_EXECUTE = 0x1200A0
GENERIC_ALL = 0x10000000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000
ACE_INHERIT_ONLY = 0x08
ACE_INHERITED = 0x10

_ACL_REVISION = 2
_SECURITY_DESCRIPTOR_REVISION = 1
_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 0x0001
_GROUP_SECURITY_INFORMATION = 0x0002
_DACL_SECURITY_INFORMATION = 0x0004
_SE_DACL_PROTECTED = 0x1000
_ACCESS_ALLOWED_ACE_TYPE = 0
_ACCESS_DENIED_ACE_TYPE = 1
_ACL_SIZE_INFORMATION_CLASS = 2
_TOKEN_USER_INFORMATION_CLASS = 1
_TOKEN_QUERY = 0x0008
_TOKEN_DUPLICATE = 0x0002
_SECURITY_IMPERSONATION = 2
_WIN_LOCAL_SYSTEM_SID = 22
_WIN_BUILTIN_ADMINISTRATORS_SID = 26
_FILE_ATTRIBUTE_DIRECTORY = 0x10
_FILE_ATTRIBUTE_NORMAL = 0x80
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_GENERIC_WRITE = 0x40000000
_CREATE_NEW = 1
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
_ERROR_INSUFFICIENT_BUFFER = 122
_ERROR_FILE_EXISTS = 80
_ERROR_ALREADY_EXISTS = 183
_SAFE_CODE = re.compile(r"[A-Z][A-Z0-9_]{0,63}")


class WindowsAclError(ValueError):
    """A stable public code with no path, SID, username, or ACL text."""

    def __init__(self, code: str) -> None:
        if not isinstance(code, str) or _SAFE_CODE.fullmatch(code) is None:
            raise ValueError("ACL error code must be a stable uppercase code")
        super().__init__(code)
        self.code = code


class AclPrincipal(StrEnum):
    CURRENT_USER = "current_user"
    SYSTEM = "system"
    ADMINISTRATORS = "administrators"
    OTHER = "other"


class AclAceType(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True, slots=True)
class AclAce:
    principal: AclPrincipal
    access_mask: int
    ace_type: AclAceType
    inherited: bool
    ace_flags: int = 0


@dataclass(frozen=True, slots=True)
class AclSnapshot:
    is_directory: bool
    is_reparse_point: bool
    owner_principal: AclPrincipal
    owned_by_current_user: bool
    dacl_present: bool
    dacl_protected: bool
    effective_current_user_access: int
    aces: tuple[AclAce, ...]


@dataclass(frozen=True, slots=True)
class PrivateAclFacts:
    owner_verified: bool
    dacl_protected: bool
    current_user_full_control: bool
    parent_delete_child_restricted: bool


class WindowsAclPort(Protocol):
    """Injectable boundary for fake DACL matrices; snapshots contain no raw SIDs."""

    def create_private_directory(self, path: Path) -> None: ...

    def create_private_file(self, path: Path) -> int: ...

    def inspect(self, path: Path) -> AclSnapshot: ...


class WindowsAclProbe:
    """Create or verify one dedicated directory and its immediate parent."""

    def __init__(self, *, port: WindowsAclPort | None = None) -> None:
        if port is not None:
            self._port = port
            return
        try:
            self._port = _Win32AclPort()
        except WindowsAclError:
            raise
        except Exception:
            raise WindowsAclError("ACL_OS_ERROR") from None

    def initialize_new_root(self, path: str | os.PathLike[str]) -> PrivateAclFacts:
        """Create a new directory with its private DACL; never modify an existing one."""
        candidate = _prepare_path(path)
        parent = _read_snapshot(self._port, candidate.parent)
        _validate_parent(parent)
        try:
            self._port.create_private_directory(candidate)
        except FileExistsError:
            raise WindowsAclError("ACL_ALREADY_EXISTS") from None
        except WindowsAclError:
            raise
        except Exception:
            raise WindowsAclError("ACL_OS_ERROR") from None
        snapshot = _read_snapshot(self._port, candidate)
        _validate_private_root(snapshot)
        _validate_parent(_read_snapshot(self._port, candidate.parent))
        return _safe_facts()

    def initialize_new_file(self, path: str | os.PathLike[str]) -> int:
        """Create and validate one private file, returning its owned descriptor."""
        candidate = _prepare_path(path)
        _validate_parent(_read_snapshot(self._port, candidate.parent))
        try:
            descriptor = self._port.create_private_file(candidate)
        except FileExistsError:
            raise WindowsAclError("ACL_ALREADY_EXISTS") from None
        except WindowsAclError:
            raise
        except Exception:
            raise WindowsAclError("ACL_OS_ERROR") from None
        try:
            identity = os.fstat(descriptor)
        except Exception:
            os.close(descriptor)
            raise WindowsAclError("ACL_OS_ERROR") from None
        try:
            snapshot = _read_snapshot(self._port, candidate)
            _validate_private_file(snapshot)
            _validate_parent(_read_snapshot(self._port, candidate.parent))
        except WindowsAclError:
            if not _rollback_new_file(candidate, descriptor, identity):
                raise WindowsAclError("ACL_RECOVERY_REQUIRED") from None
            raise
        except Exception:
            if not _rollback_new_file(candidate, descriptor, identity):
                raise WindowsAclError("ACL_RECOVERY_REQUIRED") from None
            raise WindowsAclError("ACL_OS_ERROR") from None
        return descriptor

    def inspect_current_file(self, path: str | os.PathLike[str]) -> PrivateAclFacts:
        """Read and verify one private file and its immediate parent."""
        candidate = _prepare_path(path)
        _validate_private_file(_read_snapshot(self._port, candidate))
        _validate_parent(_read_snapshot(self._port, candidate.parent))
        return _safe_facts()

    def inspect_current(self, path: str | os.PathLike[str]) -> PrivateAclFacts:
        """Read and verify the directory and parent without changing either ACL."""
        candidate = _prepare_path(path)
        snapshot = _read_snapshot(self._port, candidate)
        _validate_private_root(snapshot)
        _validate_parent(_read_snapshot(self._port, candidate.parent))
        return _safe_facts()


def _safe_facts() -> PrivateAclFacts:
    return PrivateAclFacts(
        owner_verified=True,
        dacl_protected=True,
        current_user_full_control=True,
        parent_delete_child_restricted=True,
    )


def _prepare_path(path: str | os.PathLike[str]) -> Path:
    try:
        raw = os.fspath(path)
        if not isinstance(raw, str) or not raw:
            raise TypeError
        candidate = Path(raw)
        if (
            not candidate.is_absolute()
            or not candidate.anchor
            or candidate.parent == candidate
            or ".." in candidate.parts
        ):
            raise ValueError
        return candidate
    except TypeError, ValueError, OSError:
        raise WindowsAclError("ACL_PATH_INVALID") from None


def _read_snapshot(port: WindowsAclPort, path: Path) -> AclSnapshot:
    try:
        return port.inspect(path)
    except WindowsAclError:
        raise
    except Exception:
        raise WindowsAclError("ACL_OS_ERROR") from None


def _valid_snapshot_shape(snapshot: AclSnapshot) -> bool:
    if not isinstance(snapshot, AclSnapshot) or not isinstance(snapshot.aces, tuple):
        return False
    boolean_fields = (
        snapshot.is_directory,
        snapshot.is_reparse_point,
        snapshot.owned_by_current_user,
        snapshot.dacl_present,
        snapshot.dacl_protected,
    )
    if any(type(value) is not bool for value in boolean_fields):
        return False
    if not isinstance(snapshot.owner_principal, AclPrincipal):
        return False
    if snapshot.owned_by_current_user != (snapshot.owner_principal is AclPrincipal.CURRENT_USER):
        return False
    if not _valid_mask(snapshot.effective_current_user_access):
        return False
    return all(
        isinstance(ace, AclAce)
        and isinstance(ace.principal, AclPrincipal)
        and isinstance(ace.ace_type, AclAceType)
        and type(ace.inherited) is bool
        and type(ace.ace_flags) is int
        and 0 <= ace.ace_flags <= 0xFF
        and ace.inherited == bool(ace.ace_flags & ACE_INHERITED)
        and _valid_mask(ace.access_mask)
        for ace in snapshot.aces
    )


def _valid_mask(value: object) -> bool:
    return type(value) is int and 0 <= value <= 0xFFFFFFFF


def _validate_private_root(snapshot: AclSnapshot) -> None:
    _validate_private_object(snapshot, directory=True)


def _validate_private_file(snapshot: AclSnapshot) -> None:
    _validate_private_object(snapshot, directory=False)


def _validate_private_object(snapshot: AclSnapshot, *, directory: bool) -> None:
    if not _valid_snapshot_shape(snapshot):
        raise WindowsAclError("ACL_PRIVATE_PROFILE_REJECTED")
    if snapshot.is_directory != directory:
        code = "ACL_NOT_DIRECTORY" if directory else "ACL_NOT_FILE"
        raise WindowsAclError(code)
    if snapshot.is_reparse_point:
        raise WindowsAclError("ACL_REPARSE_POINT_REJECTED")
    if not snapshot.owned_by_current_user:
        raise WindowsAclError("ACL_OWNER_MISMATCH")
    if not snapshot.dacl_present:
        raise WindowsAclError("ACL_DACL_MISSING")
    if not snapshot.dacl_protected:
        raise WindowsAclError("ACL_INHERITANCE_NOT_DISABLED")
    if any(ace.inherited for ace in snapshot.aces):
        raise WindowsAclError("ACL_INHERITED_ACE_REJECTED")
    if any(
        ace.principal is AclPrincipal.OTHER and ace.ace_type is AclAceType.ALLOW
        for ace in snapshot.aces
    ):
        raise WindowsAclError("ACL_UNTRUSTED_ALLOW_REJECTED")
    if any(ace.ace_flags != 0 for ace in snapshot.aces):
        raise WindowsAclError("ACL_PRIVATE_PROFILE_REJECTED")
    expected = {
        (AclPrincipal.CURRENT_USER, FILE_ALL_ACCESS, AclAceType.ALLOW, 0),
        (AclPrincipal.SYSTEM, FILE_ALL_ACCESS, AclAceType.ALLOW, 0),
        (AclPrincipal.ADMINISTRATORS, FILE_ALL_ACCESS, AclAceType.ALLOW, 0),
    }
    actual = [
        (ace.principal, ace.access_mask, ace.ace_type, ace.ace_flags) for ace in snapshot.aces
    ]
    if len(actual) != len(expected) or set(actual) != expected:
        raise WindowsAclError("ACL_PRIVATE_PROFILE_REJECTED")
    if snapshot.effective_current_user_access != FILE_ALL_ACCESS:
        raise WindowsAclError("ACL_CURRENT_USER_ACCESS_REJECTED")


def _validate_parent(snapshot: AclSnapshot) -> None:
    if not _valid_snapshot_shape(snapshot):
        raise WindowsAclError("ACL_PARENT_DELETE_CHILD_REJECTED")
    if not snapshot.is_directory:
        raise WindowsAclError("ACL_NOT_DIRECTORY")
    if snapshot.is_reparse_point:
        raise WindowsAclError("ACL_REPARSE_POINT_REJECTED")
    if not snapshot.dacl_present:
        raise WindowsAclError("ACL_PARENT_DELETE_CHILD_REJECTED")
    if snapshot.owner_principal not in {
        AclPrincipal.CURRENT_USER,
        AclPrincipal.SYSTEM,
        AclPrincipal.ADMINISTRATORS,
    }:
        raise WindowsAclError("ACL_PARENT_DELETE_CHILD_REJECTED")
    for ace in snapshot.aces:
        if ace.ace_type is AclAceType.UNSUPPORTED:
            raise WindowsAclError("ACL_PARENT_DELETE_CHILD_REJECTED")
        if ace.ace_flags & ACE_INHERIT_ONLY:
            continue
        if (
            ace.ace_type is AclAceType.ALLOW
            and ace.principal is AclPrincipal.OTHER
            and ace.access_mask & (FILE_DELETE_CHILD | GENERIC_ALL | WRITE_DAC | WRITE_OWNER)
        ):
            raise WindowsAclError("ACL_PARENT_DELETE_CHILD_REJECTED")


def _rollback_new_file(
    path: Path,
    descriptor: int,
    identity: os.stat_result,
) -> bool:
    """Close and remove only the exact newly created regular file."""
    try:
        os.close(descriptor)
        current = path.lstat()
        attributes = getattr(current, "st_file_attributes", 0)
        if attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
            return False
        if not stat.S_ISREG(current.st_mode) or current.st_nlink != 1:
            return False
        if (current.st_dev, current.st_ino) != (identity.st_dev, identity.st_ino):
            return False
        os.unlink(path)
        return True
    except OSError:
        return False


class _ACL(ctypes.Structure):
    _fields_ = [
        ("AclRevision", wintypes.BYTE),
        ("Sbz1", wintypes.BYTE),
        ("AclSize", wintypes.WORD),
        ("AceCount", wintypes.WORD),
        ("Sbz2", wintypes.WORD),
    ]


class _ACL_SIZE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("AceCount", wintypes.DWORD),
        ("AclBytesInUse", wintypes.DWORD),
        ("AclBytesFree", wintypes.DWORD),
    ]


class _ACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("AceType", wintypes.BYTE),
        ("AceFlags", wintypes.BYTE),
        ("AceSize", wintypes.WORD),
    ]


class _ACCESS_ALLOWED_ACE(ctypes.Structure):
    _fields_ = [
        ("Header", _ACE_HEADER),
        ("Mask", wintypes.DWORD),
        ("SidStart", wintypes.DWORD),
    ]


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]


class _TOKEN_USER(ctypes.Structure):
    _fields_ = [("User", _SID_AND_ATTRIBUTES)]


class _GENERIC_MAPPING(ctypes.Structure):
    _fields_ = [
        ("GenericRead", wintypes.DWORD),
        ("GenericWrite", wintypes.DWORD),
        ("GenericExecute", wintypes.DWORD),
        ("GenericAll", wintypes.DWORD),
    ]


class _SECURITY_DESCRIPTOR(ctypes.Structure):
    _fields_ = [
        ("Revision", wintypes.BYTE),
        ("Sbz1", wintypes.BYTE),
        ("Control", wintypes.WORD),
        ("Owner", ctypes.c_void_p),
        ("Group", ctypes.c_void_p),
        ("Sacl", ctypes.c_void_p),
        ("Dacl", ctypes.c_void_p),
    ]


_SECURITY_DESCRIPTOR_MIN_LENGTH = ctypes.sizeof(_SECURITY_DESCRIPTOR)


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wintypes.BOOL),
    ]


class _Win32AclPort:
    """Win32 adapter which keeps process identity and raw security data private."""

    def __init__(self) -> None:
        if os.name != "nt":
            raise WindowsAclError("ACL_UNSUPPORTED_PLATFORM")
        self._advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        self._kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._configure_api()
        self._token_user_buffer = self._read_current_user()
        token_user = _TOKEN_USER.from_buffer(self._token_user_buffer)
        self._current_user_sid = token_user.User.Sid
        self._system_sid_buffer = self._well_known_sid(_WIN_LOCAL_SYSTEM_SID)
        self._administrators_sid_buffer = self._well_known_sid(_WIN_BUILTIN_ADMINISTRATORS_SID)
        self._system_sid = ctypes.addressof(self._system_sid_buffer)
        self._administrators_sid = ctypes.addressof(self._administrators_sid_buffer)

    def _configure_api(self) -> None:
        advapi32 = self._advapi32
        kernel32 = self._kernel32
        pointer = ctypes.POINTER
        void_p = ctypes.c_void_p
        dword = wintypes.DWORD
        bool_p = pointer(wintypes.BOOL)

        advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, dword, pointer(wintypes.HANDLE)]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.GetTokenInformation.argtypes = [
            wintypes.HANDLE,
            dword,
            void_p,
            dword,
            pointer(dword),
        ]
        advapi32.GetTokenInformation.restype = wintypes.BOOL
        advapi32.CreateWellKnownSid.argtypes = [dword, void_p, void_p, pointer(dword)]
        advapi32.CreateWellKnownSid.restype = wintypes.BOOL
        advapi32.EqualSid.argtypes = [void_p, void_p]
        advapi32.EqualSid.restype = wintypes.BOOL
        advapi32.GetLengthSid.argtypes = [void_p]
        advapi32.GetLengthSid.restype = dword
        advapi32.GetNamedSecurityInfoW.argtypes = [
            wintypes.LPCWSTR,
            dword,
            dword,
            pointer(void_p),
            pointer(void_p),
            pointer(void_p),
            pointer(void_p),
            pointer(void_p),
        ]
        advapi32.GetNamedSecurityInfoW.restype = dword
        advapi32.GetSecurityDescriptorOwner.argtypes = [void_p, pointer(void_p), bool_p]
        advapi32.GetSecurityDescriptorOwner.restype = wintypes.BOOL
        advapi32.GetSecurityDescriptorDacl.argtypes = [void_p, bool_p, pointer(void_p), bool_p]
        advapi32.GetSecurityDescriptorDacl.restype = wintypes.BOOL
        advapi32.GetSecurityDescriptorControl.argtypes = [
            void_p,
            pointer(wintypes.WORD),
            pointer(dword),
        ]
        advapi32.GetSecurityDescriptorControl.restype = wintypes.BOOL
        advapi32.GetAclInformation.argtypes = [void_p, void_p, dword, dword]
        advapi32.GetAclInformation.restype = wintypes.BOOL
        advapi32.GetAce.argtypes = [void_p, dword, pointer(void_p)]
        advapi32.GetAce.restype = wintypes.BOOL
        advapi32.InitializeSecurityDescriptor.argtypes = [void_p, dword]
        advapi32.InitializeSecurityDescriptor.restype = wintypes.BOOL
        advapi32.InitializeAcl.argtypes = [void_p, dword, dword]
        advapi32.InitializeAcl.restype = wintypes.BOOL
        advapi32.AddAccessAllowedAce.argtypes = [void_p, dword, dword, void_p]
        advapi32.AddAccessAllowedAce.restype = wintypes.BOOL
        advapi32.SetSecurityDescriptorDacl.argtypes = [void_p, wintypes.BOOL, void_p, wintypes.BOOL]
        advapi32.SetSecurityDescriptorDacl.restype = wintypes.BOOL
        advapi32.SetSecurityDescriptorOwner.argtypes = [void_p, void_p, wintypes.BOOL]
        advapi32.SetSecurityDescriptorOwner.restype = wintypes.BOOL
        advapi32.SetSecurityDescriptorControl.argtypes = [void_p, wintypes.WORD, wintypes.WORD]
        advapi32.SetSecurityDescriptorControl.restype = wintypes.BOOL
        advapi32.MakeSelfRelativeSD.argtypes = [void_p, void_p, pointer(dword)]
        advapi32.MakeSelfRelativeSD.restype = wintypes.BOOL
        advapi32.DuplicateToken.argtypes = [
            wintypes.HANDLE,
            dword,
            pointer(wintypes.HANDLE),
        ]
        advapi32.DuplicateToken.restype = wintypes.BOOL
        advapi32.AccessCheck.argtypes = [
            void_p,
            wintypes.HANDLE,
            dword,
            pointer(_GENERIC_MAPPING),
            void_p,
            pointer(dword),
            pointer(dword),
            bool_p,
        ]
        advapi32.AccessCheck.restype = wintypes.BOOL

        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, void_p]
        kernel32.CreateDirectoryW.restype = wintypes.BOOL
        kernel32.CreateFileW.argtypes = [
            wintypes.LPCWSTR,
            dword,
            dword,
            void_p,
            dword,
            dword,
            wintypes.HANDLE,
        ]
        kernel32.CreateFileW.restype = wintypes.HANDLE
        kernel32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
        kernel32.GetFileAttributesW.restype = dword
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.LocalFree.argtypes = [void_p]
        kernel32.LocalFree.restype = void_p

    def _raise_last_error(self, operation: str) -> None:
        error = ctypes.get_last_error()
        raise OSError(error, operation)

    def _read_current_user(self) -> ctypes.Array:
        process_token = wintypes.HANDLE()
        process = self._kernel32.GetCurrentProcess()
        if not self._advapi32.OpenProcessToken(process, _TOKEN_QUERY, ctypes.byref(process_token)):
            self._raise_last_error("OpenProcessToken")
        try:
            size = wintypes.DWORD()
            result = self._advapi32.GetTokenInformation(
                process_token, _TOKEN_USER_INFORMATION_CLASS, None, 0, ctypes.byref(size)
            )
            if result or ctypes.get_last_error() != _ERROR_INSUFFICIENT_BUFFER:
                self._raise_last_error("GetTokenInformation")
            buffer = ctypes.create_string_buffer(size.value)
            if not self._advapi32.GetTokenInformation(
                process_token,
                _TOKEN_USER_INFORMATION_CLASS,
                buffer,
                size,
                ctypes.byref(size),
            ):
                self._raise_last_error("GetTokenInformation")
            return buffer
        finally:
            self._kernel32.CloseHandle(process_token)

    def _well_known_sid(self, sid_type: int) -> ctypes.Array:
        size = wintypes.DWORD()
        result = self._advapi32.CreateWellKnownSid(sid_type, None, None, ctypes.byref(size))
        if result or ctypes.get_last_error() != _ERROR_INSUFFICIENT_BUFFER:
            self._raise_last_error("CreateWellKnownSid")
        buffer = ctypes.create_string_buffer(size.value)
        if not self._advapi32.CreateWellKnownSid(sid_type, None, buffer, ctypes.byref(size)):
            self._raise_last_error("CreateWellKnownSid")
        return buffer

    def _principal(self, sid: int) -> AclPrincipal:
        if self._advapi32.EqualSid(sid, self._current_user_sid):
            return AclPrincipal.CURRENT_USER
        if self._advapi32.EqualSid(sid, self._system_sid):
            return AclPrincipal.SYSTEM
        if self._advapi32.EqualSid(sid, self._administrators_sid):
            return AclPrincipal.ADMINISTRATORS
        return AclPrincipal.OTHER

    def _private_security_attributes(self):
        sids = (self._current_user_sid, self._system_sid, self._administrators_sid)
        absolute = ctypes.create_string_buffer(_SECURITY_DESCRIPTOR_MIN_LENGTH)
        if not self._advapi32.InitializeSecurityDescriptor(absolute, _SECURITY_DESCRIPTOR_REVISION):
            self._raise_last_error("InitializeSecurityDescriptor")
        ace_sizes = [(8 + self._advapi32.GetLengthSid(sid) + 3) & ~3 for sid in sids]
        acl_size = ctypes.sizeof(_ACL) + sum(ace_sizes)
        acl = ctypes.create_string_buffer(acl_size)
        if not self._advapi32.InitializeAcl(acl, acl_size, _ACL_REVISION):
            self._raise_last_error("InitializeAcl")
        for sid in sids:
            if not self._advapi32.AddAccessAllowedAce(acl, _ACL_REVISION, FILE_ALL_ACCESS, sid):
                self._raise_last_error("AddAccessAllowedAce")
        if not self._advapi32.SetSecurityDescriptorOwner(absolute, self._current_user_sid, False):
            self._raise_last_error("SetSecurityDescriptorOwner")
        if not self._advapi32.SetSecurityDescriptorDacl(absolute, True, acl, False):
            self._raise_last_error("SetSecurityDescriptorDacl")
        if not self._advapi32.SetSecurityDescriptorControl(
            absolute, _SE_DACL_PROTECTED, _SE_DACL_PROTECTED
        ):
            self._raise_last_error("SetSecurityDescriptorControl")

        relative_size = wintypes.DWORD()
        result = self._advapi32.MakeSelfRelativeSD(absolute, None, ctypes.byref(relative_size))
        if result or ctypes.get_last_error() != _ERROR_INSUFFICIENT_BUFFER:
            self._raise_last_error("MakeSelfRelativeSD")
        relative = ctypes.create_string_buffer(relative_size.value)
        if not self._advapi32.MakeSelfRelativeSD(absolute, relative, ctypes.byref(relative_size)):
            self._raise_last_error("MakeSelfRelativeSD")
        attributes = _SECURITY_ATTRIBUTES(
            ctypes.sizeof(_SECURITY_ATTRIBUTES), ctypes.addressof(relative), False
        )
        return attributes, relative, absolute, acl

    def create_private_directory(self, path: Path) -> None:
        attributes, _relative, _absolute, _acl = self._private_security_attributes()
        if self._kernel32.CreateDirectoryW(str(path), ctypes.byref(attributes)):
            return
        error = ctypes.get_last_error()
        if error in {_ERROR_FILE_EXISTS, _ERROR_ALREADY_EXISTS}:
            raise FileExistsError(error, "CreateDirectoryW")
        raise OSError(error, "CreateDirectoryW")

    def create_private_file(self, path: Path) -> int:
        import msvcrt

        attributes, _relative, _absolute, _acl = self._private_security_attributes()
        handle = self._kernel32.CreateFileW(
            str(path),
            _GENERIC_WRITE,
            0,
            ctypes.byref(attributes),
            _CREATE_NEW,
            _FILE_ATTRIBUTE_NORMAL,
            None,
        )
        if handle == _INVALID_HANDLE_VALUE:
            error = ctypes.get_last_error()
            if error in {_ERROR_FILE_EXISTS, _ERROR_ALREADY_EXISTS}:
                raise FileExistsError(error, "CreateFileW")
            raise OSError(error, "CreateFileW")
        try:
            descriptor = msvcrt.open_osfhandle(handle, os.O_NOINHERIT)
        except Exception:
            self._kernel32.CloseHandle(handle)
            raise
        try:
            msvcrt.setmode(descriptor, os.O_BINARY)
        except Exception:
            os.close(descriptor)
            raise
        return descriptor

    def inspect(self, path: Path) -> AclSnapshot:
        attributes = self._kernel32.GetFileAttributesW(str(path))
        if attributes == _INVALID_FILE_ATTRIBUTES:
            self._raise_last_error("GetFileAttributesW")
        descriptor = ctypes.c_void_p()
        result = self._advapi32.GetNamedSecurityInfoW(
            str(path),
            _SE_FILE_OBJECT,
            _OWNER_SECURITY_INFORMATION | _GROUP_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            ctypes.byref(descriptor),
        )
        if result:
            raise OSError(result, "GetNamedSecurityInfoW")
        try:
            return self._snapshot(descriptor, attributes)
        finally:
            self._kernel32.LocalFree(descriptor)

    def _snapshot(
        self,
        descriptor: ctypes.c_void_p,
        attributes: int,
    ) -> AclSnapshot:
        descriptor_owner = ctypes.c_void_p()
        owner_defaulted = wintypes.BOOL()
        if not self._advapi32.GetSecurityDescriptorOwner(
            descriptor, ctypes.byref(descriptor_owner), ctypes.byref(owner_defaulted)
        ):
            self._raise_last_error("GetSecurityDescriptorOwner")
        dacl_present = wintypes.BOOL()
        descriptor_dacl = ctypes.c_void_p()
        dacl_defaulted = wintypes.BOOL()
        if not self._advapi32.GetSecurityDescriptorDacl(
            descriptor,
            ctypes.byref(dacl_present),
            ctypes.byref(descriptor_dacl),
            ctypes.byref(dacl_defaulted),
        ):
            self._raise_last_error("GetSecurityDescriptorDacl")
        control = wintypes.WORD()
        revision = wintypes.DWORD()
        if not self._advapi32.GetSecurityDescriptorControl(
            descriptor, ctypes.byref(control), ctypes.byref(revision)
        ):
            self._raise_last_error("GetSecurityDescriptorControl")

        aces: tuple[AclAce, ...] = ()
        has_dacl = bool(dacl_present.value and descriptor_dacl.value)
        if has_dacl:
            aces = self._read_aces(descriptor_dacl)
        owner_principal = (
            self._principal(descriptor_owner.value)
            if descriptor_owner.value
            else AclPrincipal.OTHER
        )
        effective_access = self._effective_current_user_access(descriptor) if has_dacl else 0
        return AclSnapshot(
            is_directory=bool(attributes & _FILE_ATTRIBUTE_DIRECTORY),
            is_reparse_point=bool(attributes & _FILE_ATTRIBUTE_REPARSE_POINT),
            owner_principal=owner_principal,
            owned_by_current_user=owner_principal is AclPrincipal.CURRENT_USER,
            dacl_present=has_dacl,
            dacl_protected=bool(control.value & _SE_DACL_PROTECTED),
            effective_current_user_access=effective_access,
            aces=aces,
        )

    def _read_aces(self, dacl: ctypes.c_void_p) -> tuple[AclAce, ...]:
        information = _ACL_SIZE_INFORMATION()
        if not self._advapi32.GetAclInformation(
            dacl,
            ctypes.byref(information),
            ctypes.sizeof(information),
            _ACL_SIZE_INFORMATION_CLASS,
        ):
            self._raise_last_error("GetAclInformation")
        aces = []
        for index in range(information.AceCount):
            ace_pointer = ctypes.c_void_p()
            if not self._advapi32.GetAce(dacl, index, ctypes.byref(ace_pointer)):
                self._raise_last_error("GetAce")
            header = _ACE_HEADER.from_address(ace_pointer.value)
            inherited = bool(header.AceFlags & ACE_INHERITED)
            if header.AceType not in {_ACCESS_ALLOWED_ACE_TYPE, _ACCESS_DENIED_ACE_TYPE}:
                aces.append(
                    AclAce(
                        AclPrincipal.OTHER,
                        0,
                        AclAceType.UNSUPPORTED,
                        inherited,
                        header.AceFlags,
                    )
                )
                continue
            ace = _ACCESS_ALLOWED_ACE.from_address(ace_pointer.value)
            sid = ace_pointer.value + _ACCESS_ALLOWED_ACE.SidStart.offset
            aces.append(
                AclAce(
                    principal=self._principal(sid),
                    access_mask=ace.Mask,
                    ace_type=(
                        AclAceType.ALLOW
                        if header.AceType == _ACCESS_ALLOWED_ACE_TYPE
                        else AclAceType.DENY
                    ),
                    inherited=inherited,
                    ace_flags=header.AceFlags,
                )
            )
        return tuple(aces)

    def _effective_current_user_access(self, descriptor: ctypes.c_void_p) -> int:
        process_token = wintypes.HANDLE()
        impersonation_token = wintypes.HANDLE()
        process = self._kernel32.GetCurrentProcess()
        if not self._advapi32.OpenProcessToken(
            process,
            _TOKEN_QUERY | _TOKEN_DUPLICATE,
            ctypes.byref(process_token),
        ):
            self._raise_last_error("OpenProcessToken")
        try:
            if not self._advapi32.DuplicateToken(
                process_token,
                _SECURITY_IMPERSONATION,
                ctypes.byref(impersonation_token),
            ):
                self._raise_last_error("DuplicateToken")
            mapping = _GENERIC_MAPPING(
                FILE_GENERIC_READ,
                FILE_GENERIC_WRITE,
                FILE_GENERIC_EXECUTE,
                FILE_ALL_ACCESS,
            )
            privileges = ctypes.create_string_buffer(1024)
            privilege_length = wintypes.DWORD(ctypes.sizeof(privileges))
            granted = wintypes.DWORD()
            status = wintypes.BOOL()
            if not self._advapi32.AccessCheck(
                descriptor,
                impersonation_token,
                FILE_ALL_ACCESS,
                ctypes.byref(mapping),
                privileges,
                ctypes.byref(privilege_length),
                ctypes.byref(granted),
                ctypes.byref(status),
            ):
                self._raise_last_error("AccessCheck")
            return granted.value if status.value else 0
        finally:
            if impersonation_token:
                self._kernel32.CloseHandle(impersonation_token)
            self._kernel32.CloseHandle(process_token)


__all__ = [
    "ACE_INHERITED",
    "ACE_INHERIT_ONLY",
    "FILE_ALL_ACCESS",
    "FILE_DELETE_CHILD",
    "FILE_GENERIC_EXECUTE",
    "FILE_GENERIC_READ",
    "FILE_GENERIC_WRITE",
    "GENERIC_ALL",
    "WRITE_DAC",
    "WRITE_OWNER",
    "AclAce",
    "AclAceType",
    "AclPrincipal",
    "AclSnapshot",
    "PrivateAclFacts",
    "WindowsAclError",
    "WindowsAclPort",
    "WindowsAclProbe",
]
