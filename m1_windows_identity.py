"""Windows identity and local named-pipe transport for the M1 experiment.

The pipe authorizes Windows SIDs.  Application authorization must additionally
check the returned logon ID and the purpose of each request.
"""
from __future__ import annotations

import ctypes
import json
import math
import os
import re
import struct
import threading
import time
from dataclasses import dataclass
from ctypes import wintypes


@dataclass(frozen=True)
class WindowsIdentity:
    sid: str
    logon_id: str


_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,100}$")
_SID = re.compile(r"^S-1-(?:[0-9]+)(?:-[0-9]+)+$")
_MAX_FRAME = 65536
_INVALID_HANDLE = ctypes.c_void_p(-1).value
_ERROR_IO_PENDING = 997
_ERROR_PIPE_CONNECTED = 535
_ERROR_PIPE_BUSY = 231
_ERROR_FILE_NOT_FOUND = 2
_WAIT_OBJECT_0 = 0
_WAIT_TIMEOUT = 258
_TOKEN_QUERY = 0x0008
_READ_CONTROL = 0x00020000
# CreateFileW also needs FILE_READ_ATTRIBUTES when a separate account opens the pipe.
_CLIENT_ACCESS = 0x00120083  # READ_CONTROL | SYNCHRONIZE | READ_ATTRIBUTES | READ_DATA | WRITE_DATA
_OVERLAPPED = 0x40000000
_FIRST_INSTANCE = 0x00080000
_SECURITY_SQOS_PRESENT = 0x00100000
_SECURITY_IDENTIFICATION = 0x00010000


def _windows():
    if os.name != "nt":
        raise OSError("Windows named pipes are required")
    return _api


def _pipe_name(name: str) -> str:
    if not isinstance(name, str) or not _NAME.fullmatch(name):
        raise ValueError("invalid local pipe name")
    return "\\\\.\\pipe\\" + name


def _validate_sid(sid: str) -> str:
    if not isinstance(sid, str) or not _SID.fullmatch(sid) or len(sid) > 184:
        raise ValueError("invalid Windows SID")
    return sid


def _deadline(timeout: float) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("invalid timeout")
    if not math.isfinite(timeout) or timeout <= 0 or timeout > 300:
        raise ValueError("invalid timeout")
    return time.monotonic() + timeout


def _encode(value: dict) -> bytes:
    if not isinstance(value, dict):
        raise ValueError("message must be an object")
    data = json.dumps(value, ensure_ascii=True, allow_nan=False,
                      separators=(",", ":")).encode("utf-8")
    if not 0 < len(data) <= _MAX_FRAME:
        raise ValueError("message exceeds the size limit")
    return struct.pack("<I", len(data)) + data


def _decode(data: bytes) -> dict:
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate message key")
            result[key] = value
        return result

    def invalid_constant(_value):
        raise ValueError("invalid JSON constant")

    value = json.loads(data.decode("utf-8"), object_pairs_hook=unique_object,
                       parse_constant=invalid_constant)
    if not isinstance(value, dict):
        raise ValueError("message must be an object")
    return value


if os.name == "nt":
    class _Luid(ctypes.Structure):
        _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

    class _TokenStatistics(ctypes.Structure):
        _fields_ = [
            ("TokenId", _Luid), ("AuthenticationId", _Luid),
            ("ExpirationTime", ctypes.c_int64), ("TokenType", wintypes.DWORD),
            ("ImpersonationLevel", wintypes.DWORD), ("DynamicCharged", wintypes.DWORD),
            ("DynamicAvailable", wintypes.DWORD), ("GroupCount", wintypes.DWORD),
            ("PrivilegeCount", wintypes.DWORD), ("ModifiedId", _Luid),
        ]

    class _SecurityAttributes(ctypes.Structure):
        _fields_ = [("nLength", wintypes.DWORD), ("lpSecurityDescriptor", ctypes.c_void_p),
                    ("bInheritHandle", wintypes.BOOL)]

    class _Overlapped(ctypes.Structure):
        _fields_ = [("Internal", ctypes.c_size_t), ("InternalHigh", ctypes.c_size_t),
                    ("Offset", wintypes.DWORD), ("OffsetHigh", wintypes.DWORD),
                    ("hEvent", wintypes.HANDLE)]

    def _function(library, name, result, args):
        function = getattr(library, name)
        function.restype = result
        function.argtypes = args
        return function

    class _WindowsApi:
        def __init__(self):
            k = ctypes.WinDLL("kernel32", use_last_error=True)
            a = ctypes.WinDLL("advapi32", use_last_error=True)
            h = wintypes.HANDLE
            p = ctypes.c_void_p
            dw = wintypes.DWORD
            b = wintypes.BOOL
            self.CloseHandle = _function(k, "CloseHandle", b, [h])
            self.LocalFree = _function(k, "LocalFree", p, [p])
            self.GetCurrentProcess = _function(k, "GetCurrentProcess", h, [])
            self.GetCurrentThread = _function(k, "GetCurrentThread", h, [])
            self.CreateEvent = _function(k, "CreateEventW", h, [p, b, b, wintypes.LPCWSTR])
            self.WaitForSingleObject = _function(k, "WaitForSingleObject", dw, [h, dw])
            self.CancelIoEx = _function(k, "CancelIoEx", b, [h, p])
            self.GetOverlappedResult = _function(k, "GetOverlappedResult", b, [h, p, p, b])
            self.CreateNamedPipe = _function(k, "CreateNamedPipeW", h,
                [wintypes.LPCWSTR, dw, dw, dw, dw, dw, dw, p])
            self.ConnectNamedPipe = _function(k, "ConnectNamedPipe", b, [h, p])
            self.DisconnectNamedPipe = _function(k, "DisconnectNamedPipe", b, [h])
            self.CreateFile = _function(k, "CreateFileW", h,
                [wintypes.LPCWSTR, dw, dw, p, dw, dw, h])
            self.WaitNamedPipe = _function(k, "WaitNamedPipeW", b, [wintypes.LPCWSTR, dw])
            self.ReadFile = _function(k, "ReadFile", b, [h, p, dw, p, p])
            self.WriteFile = _function(k, "WriteFile", b, [h, p, dw, p, p])
            self.OpenProcessToken = _function(a, "OpenProcessToken", b, [h, dw, p])
            self.OpenThreadToken = _function(a, "OpenThreadToken", b, [h, dw, b, p])
            self.GetTokenInformation = _function(a, "GetTokenInformation", b, [h, dw, p, dw, p])
            self.ConvertSidToStringSid = _function(a, "ConvertSidToStringSidW", b, [p, p])
            self.ConvertSecurityDescriptor = _function(
                a, "ConvertStringSecurityDescriptorToSecurityDescriptorW", b,
                [wintypes.LPCWSTR, dw, p, p])
            self.GetSecurityInfo = _function(a, "GetSecurityInfo", dw, [h, dw, dw, p, p, p, p, p])
            self.ImpersonateNamedPipeClient = _function(a, "ImpersonateNamedPipeClient", b, [h])
            self.RevertToSelf = _function(a, "RevertToSelf", b, [])

    _api = _WindowsApi()


def _raise_last_error():
    raise ctypes.WinError(ctypes.get_last_error())


def _sid_string(sid_pointer) -> str:
    api = _windows()
    string_pointer = ctypes.c_void_p()
    if not api.ConvertSidToStringSid(sid_pointer, ctypes.byref(string_pointer)):
        _raise_last_error()
    try:
        return ctypes.wstring_at(string_pointer)
    finally:
        api.LocalFree(string_pointer)


def _identity_from_token(token) -> WindowsIdentity:
    api = _windows()
    needed = wintypes.DWORD()
    api.GetTokenInformation(token, 1, None, 0, ctypes.byref(needed))
    if needed.value == 0 or needed.value > 65536:
        _raise_last_error()
    buffer = ctypes.create_string_buffer(needed.value)
    if not api.GetTokenInformation(token, 1, buffer, needed.value, ctypes.byref(needed)):
        _raise_last_error()
    sid_pointer = ctypes.cast(buffer, ctypes.POINTER(ctypes.c_void_p)).contents.value
    if not sid_pointer:
        raise OSError("token has no user SID")
    sid = _sid_string(sid_pointer)
    statistics = _TokenStatistics()
    if not api.GetTokenInformation(token, 10, ctypes.byref(statistics),
                                   ctypes.sizeof(statistics), ctypes.byref(needed)):
        _raise_last_error()
    luid = statistics.AuthenticationId
    logon_id = f"{luid.HighPart & 0xffffffff:08x}{luid.LowPart:08x}"
    return WindowsIdentity(sid, logon_id)


def _process_identity(process) -> WindowsIdentity:
    api = _windows()
    token = wintypes.HANDLE()
    if not api.OpenProcessToken(process, _TOKEN_QUERY, ctypes.byref(token)):
        _raise_last_error()
    try:
        return _identity_from_token(token)
    finally:
        api.CloseHandle(token)


def current_identity() -> WindowsIdentity:
    """Return the SID and Windows authentication LUID of this process."""
    api = _windows()
    return _process_identity(api.GetCurrentProcess())


def _pipe_owner(handle) -> str:
    api = _windows()
    sid = ctypes.c_void_p()
    descriptor = ctypes.c_void_p()
    status = api.GetSecurityInfo(handle, 6, 1, ctypes.byref(sid), None, None, None,
                                 ctypes.byref(descriptor))
    if status:
        raise ctypes.WinError(status)
    try:
        if not sid.value:
            raise OSError("pipe has no owner")
        return _sid_string(sid)
    finally:
        api.LocalFree(descriptor)


def _check_server(handle, owner_sid: str):
    if _pipe_owner(handle) != owner_sid:
        raise PermissionError("pipe owner does not match")


def _client_identity(handle) -> WindowsIdentity:
    api = _windows()
    if not api.ImpersonateNamedPipeClient(handle):
        _raise_last_error()
    try:
        token = wintypes.HANDLE()
        if not api.OpenThreadToken(api.GetCurrentThread(), _TOKEN_QUERY, True, ctypes.byref(token)):
            _raise_last_error()
        try:
            return _identity_from_token(token)
        finally:
            api.CloseHandle(token)
    finally:
        if not api.RevertToSelf():
            # Continuing on a thread with the client's token is unsafe.
            os._exit(126)


def _wait_io(handle, operation, buffer, size, deadline, stop_event=None) -> int:
    api = _windows()
    event = api.CreateEvent(None, True, False, None)
    if not event:
        _raise_last_error()
    overlap = _Overlapped()
    overlap.hEvent = event
    transferred = wintypes.DWORD()
    try:
        if operation == "connect":
            ok = api.ConnectNamedPipe(handle, ctypes.byref(overlap))
        elif operation == "read":
            ok = api.ReadFile(handle, buffer, size, ctypes.byref(transferred), ctypes.byref(overlap))
        else:
            ok = api.WriteFile(handle, buffer, size, ctypes.byref(transferred), ctypes.byref(overlap))
        if ok:
            return transferred.value
        error = ctypes.get_last_error()
        if operation == "connect" and error == _ERROR_PIPE_CONNECTED:
            return 0
        if error != _ERROR_IO_PENDING:
            raise ctypes.WinError(error)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or (stop_event is not None and stop_event.is_set()):
                api.CancelIoEx(handle, ctypes.byref(overlap))
                api.WaitForSingleObject(event, 0xffffffff)
                raise TimeoutError("named pipe operation timed out")
            wait_ms = min(100, max(1, math.ceil(remaining * 1000)))
            result = api.WaitForSingleObject(event, wait_ms)
            if result == _WAIT_TIMEOUT:
                continue
            if result != _WAIT_OBJECT_0:
                _raise_last_error()
            if not api.GetOverlappedResult(handle, ctypes.byref(overlap),
                                           ctypes.byref(transferred), False):
                _raise_last_error()
            return transferred.value
    finally:
        api.CloseHandle(event)


def _read_exact(handle, size: int, deadline: float, stop_event=None) -> bytes:
    data = bytearray()
    while len(data) < size:
        buffer = ctypes.create_string_buffer(size - len(data))
        count = _wait_io(handle, "read", buffer, len(buffer), deadline, stop_event)
        if count == 0:
            raise EOFError("pipe closed during message")
        data.extend(buffer.raw[:count])
    return bytes(data)


def _write_all(handle, data: bytes, deadline: float, stop_event=None):
    offset = 0
    while offset < len(data):
        chunk = data[offset:]
        buffer = ctypes.create_string_buffer(chunk)
        count = _wait_io(handle, "write", buffer, len(chunk), deadline, stop_event)
        if count == 0:
            raise EOFError("pipe closed during write")
        offset += count


def _receive(handle, deadline: float, stop_event=None) -> dict:
    size = struct.unpack("<I", _read_exact(handle, 4, deadline, stop_event))[0]
    if not 0 < size <= _MAX_FRAME:
        raise ValueError("invalid message size")
    return _decode(_read_exact(handle, size, deadline, stop_event))


def call(name: str, *, owner_sid: str, payload: dict, timeout: float = 5.0) -> dict:
    """Send a bounded request after authenticating the pipe owner."""
    api = _windows()
    path = _pipe_name(name)
    owner_sid = _validate_sid(owner_sid)
    data = _encode(payload)
    deadline = _deadline(timeout)
    while True:
        handle = api.CreateFile(path, _CLIENT_ACCESS, 0, None, 3,
                                _OVERLAPPED | _SECURITY_SQOS_PRESENT |
                                _SECURITY_IDENTIFICATION, None)
        if handle != _INVALID_HANDLE:
            break
        error = ctypes.get_last_error()
        if error not in (_ERROR_PIPE_BUSY, _ERROR_FILE_NOT_FOUND):
            raise ctypes.WinError(error)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("named pipe unavailable")
        if error == _ERROR_PIPE_BUSY:
            api.WaitNamedPipe(path, min(100, max(1, math.ceil(remaining * 1000))))
        else:
            time.sleep(min(0.01, remaining))
    try:
        _check_server(handle, owner_sid)
        _write_all(handle, data, deadline)
        response = _receive(handle, deadline)
        _write_all(handle, b"\x01", deadline)
        if response.get("ok") is not True or not isinstance(response.get("result"), dict):
            raise PermissionError("named pipe request rejected")
        return response["result"]
    finally:
        api.CloseHandle(handle)


def serve(name: str, *, owner_sid: str, client_sids, handler,
          stop_event: threading.Event | None = None, request_timeout: float = 5.0,
          ready_event: threading.Event | None = None):
    """Serve one connection at a time, retaining the first pipe instance.

    The handler runs only after the Windows client token has been verified and
    the server thread has reverted its impersonation.  On handler failure the
    client receives a generic rejection without exception details.
    """
    api = _windows()
    path = _pipe_name(name)
    owner_sid = _validate_sid(owner_sid)
    clients = tuple(dict.fromkeys(_validate_sid(sid) for sid in client_sids))
    if not clients or not callable(handler):
        raise ValueError("client SIDs and handler are required")
    if owner_sid in clients:
        raise ValueError("pipe clients must use identities distinct from the owner")
    _deadline(request_timeout)
    if current_identity().sid != owner_sid:
        raise PermissionError("pipe owner must be the service identity")
    # The client uses the same specific rights to open the pipe. FILE_GENERIC_WRITE
    # would also grant FILE_CREATE_PIPE_INSTANCE.
    aces = [f"(A;;0x001f01ff;;;{owner_sid})"]
    aces.extend(f"(A;;0x{_CLIENT_ACCESS:08x};;;{sid})" for sid in clients)
    descriptor = ctypes.c_void_p()
    sddl = f"O:{owner_sid}D:P" + "".join(aces)
    if not api.ConvertSecurityDescriptor(sddl, 1, ctypes.byref(descriptor), None):
        _raise_last_error()
    attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
    try:
        pipe = api.CreateNamedPipe(path, 3 | _OVERLAPPED | _FIRST_INSTANCE,
                                   8, 1, _MAX_FRAME + 4, _MAX_FRAME + 4, 0,
                                   ctypes.byref(attributes))
    finally:
        api.LocalFree(descriptor)
    if pipe == _INVALID_HANDLE:
        _raise_last_error()
    try:
        if ready_event is not None:
            ready_event.set()
        while stop_event is None or not stop_event.is_set():
            try:
                # Poll the optional stop event while waiting for a connection.
                try:
                    _wait_io(pipe, "connect", None, 0, time.monotonic() + 0.25, stop_event)
                except TimeoutError:
                    continue
                deadline = _deadline(request_timeout)
                request = _receive(pipe, deadline, stop_event)
                identity = _client_identity(pipe)
                if identity.sid not in clients:
                    raise PermissionError("client identity rejected")
                try:
                    result = handler(identity, request)
                    if not isinstance(result, dict):
                        raise ValueError("handler result must be an object")
                    response = _encode({"ok": True, "result": result})
                except Exception:
                    response = _encode({"ok": False})
                _write_all(pipe, response, deadline, stop_event)
                if _read_exact(pipe, 1, deadline, stop_event) != b"\x01":
                    raise ValueError("invalid acknowledgement")
            except (OSError, ValueError, UnicodeError, EOFError, TimeoutError):
                # A bad client cannot terminate the service or expose internals.
                pass
            finally:
                api.DisconnectNamedPipe(pipe)
    finally:
        api.CloseHandle(pipe)
