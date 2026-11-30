"""
Desktop IPC (Inter-Process Communication) Service for TrackerControl PC.
Provides authenticated, zero-pickle JSON-RPC single-instance and split-UI communication
via Win32 Named Pipes (with strict SDDL user/admin DACL) on Windows and Unix Domain Sockets
(with 0600 umask and peer-UID verification) on Linux/macOS (GlassWire-Standard Architecture).
Never exposes any open TCP/HTTP port on localhost and never uses pickle deserialization.
"""

import sys
import os
import json
import hmac
import struct
import socket
import secrets
import threading
import time
from typing import Callable, Optional, Dict, Any

from .platform_helper import PlatformHelper

IS_WINDOWS = sys.platform == "win32"
PIPE_NAME_WIN = r"\\.\pipe\TrackerControlPC_IPC_v1"
MAX_IPC_FRAME_BYTES = 8 * 1024 * 1024  # 8 MiB hard frame ceiling


def get_ipc_address() -> str:
    """Returns canonical OS-native IPC pipe/socket address."""
    if IS_WINDOWS:
        return PIPE_NAME_WIN
    else:
        data_dir = PlatformHelper.get_data_dir()
        os.makedirs(data_dir, mode=0o700, exist_ok=True)
        return os.path.join(data_dir, "trackercontrol_ipc.sock")


def get_ipc_key_path() -> str:
    """Returns path to the per-session IPC authentication secret."""
    data_dir = PlatformHelper.get_data_dir()
    os.makedirs(data_dir, exist_ok=True)
    return os.path.join(data_dir, "ipc_session.key")


def _write_ipc_secret(token: str):
    key_path = get_ipc_key_path()
    tmp_path = key_path + ".tmp"
    old_umask = None
    if not IS_WINDOWS:
        old_umask = os.umask(0o077)
    try:
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(token)
        if not IS_WINDOWS:
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, key_path)
    finally:
        if old_umask is not None:
            os.umask(old_umask)


def _read_ipc_secret() -> Optional[str]:
    key_path = get_ipc_key_path()
    try:
        with open(key_path, "r", encoding="utf-8") as f:
            val = f.read().strip()
            return val or None
    except Exception:
        return None


def _encode_frame(payload: Dict[str, Any]) -> bytes:
    raw = json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
    if len(raw) > MAX_IPC_FRAME_BYTES:
        raise ValueError("IPC payload exceeds maximum allowed frame size")
    return struct.pack(">I", len(raw)) + raw


def _decode_json_bytes(raw: bytes) -> Dict[str, Any]:
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("IPC payload must be a JSON object")
    return obj


# ==================== Win32 Named Pipe Primitives (Zero-Pickle + SDDL ACL) ====================

if IS_WINDOWS:
    import ctypes
    from ctypes import wintypes

    _kernel32 = ctypes.windll.kernel32
    _advapi32 = ctypes.windll.advapi32

    PIPE_ACCESS_DUPLEX = 0x00000003
    PIPE_TYPE_BYTE = 0x00000000
    PIPE_READMODE_BYTE = 0x00000000
    PIPE_WAIT = 0x00000000
    PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
    PIPE_UNLIMITED_INSTANCES = 255

    GENERIC_READ = 0x80000000
    GENERIC_WRITE = 0x40000000
    OPEN_EXISTING = 3
    INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
    ERROR_PIPE_CONNECTED = 535
    ERROR_BROKEN_PIPE = 109

    TOKEN_QUERY = 0x0008
    TokenUser = 1
    SDDL_REVISION_1 = 1

    class SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", wintypes.LPVOID),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("Sid", wintypes.LPVOID),
            ("Attributes", wintypes.DWORD),
        ]

    class TOKEN_USER(ctypes.Structure):
        _fields_ = [("User", SID_AND_ATTRIBUTES)]

    _kernel32.CreateNamedPipeW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(SECURITY_ATTRIBUTES)
    ]
    _kernel32.CreateNamedPipeW.restype = wintypes.HANDLE

    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE

    _kernel32.WaitNamedPipeW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD]
    _kernel32.WaitNamedPipeW.restype = wintypes.BOOL

    ERROR_PIPE_BUSY = 231

    _kernel32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, wintypes.LPVOID]
    _kernel32.ConnectNamedPipe.restype = wintypes.BOOL

    _kernel32.DisconnectNamedPipe.argtypes = [wintypes.HANDLE]
    _kernel32.DisconnectNamedPipe.restype = wintypes.BOOL

    _kernel32.ReadFile.argtypes = [
        wintypes.HANDLE, wintypes.LPVOID, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID
    ]
    _kernel32.ReadFile.restype = wintypes.BOOL

    _kernel32.WriteFile.argtypes = [
        wintypes.HANDLE, wintypes.LPCVOID, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD), wintypes.LPVOID
    ]
    _kernel32.WriteFile.restype = wintypes.BOOL

    _kernel32.FlushFileBuffers.argtypes = [wintypes.HANDLE]
    _kernel32.FlushFileBuffers.restype = wintypes.BOOL

    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL

    _kernel32.GetCurrentProcess.argtypes = []
    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE

    _kernel32.LocalFree.argtypes = [wintypes.HLOCAL]
    _kernel32.LocalFree.restype = wintypes.HLOCAL

    _advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)
    ]
    _advapi32.OpenProcessToken.restype = wintypes.BOOL

    _advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, wintypes.LPVOID,
        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
    ]
    _advapi32.GetTokenInformation.restype = wintypes.BOOL

    _advapi32.ConvertSidToStringSidW.argtypes = [
        wintypes.LPVOID, ctypes.POINTER(wintypes.LPWSTR)
    ]
    _advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.POINTER(wintypes.LPVOID), ctypes.POINTER(wintypes.ULONG)
    ]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL

    def _get_current_user_sid_string() -> Optional[str]:
        h_token = wintypes.HANDLE()
        if not _advapi32.OpenProcessToken(_kernel32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(h_token)):
            return None
        try:
            needed = wintypes.DWORD(0)
            _advapi32.GetTokenInformation(h_token, TokenUser, None, 0, ctypes.byref(needed))
            if needed.value == 0:
                return None
            buf = (ctypes.c_ubyte * needed.value)()
            if not _advapi32.GetTokenInformation(h_token, TokenUser, buf, needed.value, ctypes.byref(needed)):
                return None
            tu = ctypes.cast(buf, ctypes.POINTER(TOKEN_USER)).contents
            sid_str_ptr = wintypes.LPWSTR()
            if not _advapi32.ConvertSidToStringSidW(tu.User.Sid, ctypes.byref(sid_str_ptr)):
                return None
            try:
                return sid_str_ptr.value
            finally:
                _kernel32.LocalFree(sid_str_ptr)
        except Exception:
            return None
        finally:
            _kernel32.CloseHandle(h_token)

    def _build_pipe_security_attributes():
        """
        Builds a Win32 SECURITY_ATTRIBUTES DACL restricting the Named Pipe strictly to:
        - LocalSystem (SY)
        - Builtin Administrators (BA)
        - The current interactive user's SID (allows unprivileged --ui-client of same user)
        """
        user_sid = _get_current_user_sid_string()
        if user_sid:
            sddl = f"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;{user_sid})"
        else:
            sddl = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
        sd_ptr = wintypes.LPVOID()
        if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, ctypes.byref(sd_ptr), None
        ):
            return None, None
        sa = SECURITY_ATTRIBUTES()
        sa.nLength = ctypes.sizeof(SECURITY_ATTRIBUTES)
        sa.lpSecurityDescriptor = sd_ptr
        sa.bInheritHandle = False
        return sa, sd_ptr

    def _win_read_exact(handle, nbytes: int) -> Optional[bytes]:
        chunks = []
        remaining = nbytes
        while remaining > 0:
            buf = (ctypes.c_ubyte * remaining)()
            read_cnt = wintypes.DWORD(0)
            ok = _kernel32.ReadFile(handle, buf, remaining, ctypes.byref(read_cnt), None)
            if not ok or read_cnt.value == 0:
                return None
            chunks.append(bytes(buf[:read_cnt.value]))
            remaining -= read_cnt.value
        return b"".join(chunks)

    def _win_write_all(handle, data: bytes) -> bool:
        total = len(data)
        offset = 0
        while offset < total:
            chunk = data[offset:]
            written = wintypes.DWORD(0)
            ok = _kernel32.WriteFile(handle, chunk, len(chunk), ctypes.byref(written), None)
            if not ok or written.value == 0:
                return False
            offset += written.value
        _kernel32.FlushFileBuffers(handle)
        return True

    def _win_recv_frame(handle) -> Optional[Dict[str, Any]]:
        hdr = _win_read_exact(handle, 4)
        if not hdr:
            return None
        (length,) = struct.unpack(">I", hdr)
        if length == 0 or length > MAX_IPC_FRAME_BYTES:
            return None
        body = _win_read_exact(handle, length)
        if not body:
            return None
        return _decode_json_bytes(body)


def _posix_recv_exact(sock: socket.socket, nbytes: int) -> Optional[bytes]:
    chunks = []
    remaining = nbytes
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            return None
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _posix_recv_frame(sock: socket.socket) -> Optional[Dict[str, Any]]:
    hdr = _posix_recv_exact(sock, 4)
    if not hdr:
        return None
    (length,) = struct.unpack(">I", hdr)
    if length == 0 or length > MAX_IPC_FRAME_BYTES:
        return None
    body = _posix_recv_exact(sock, length)
    if not body:
        return None
    return _decode_json_bytes(body)


def _verify_posix_peer_uid(conn: socket.socket) -> bool:
    """Verifies UNIX domain socket peer UID matches current effective UID (or root)."""
    try:
        my_uid = os.geteuid()
        if hasattr(socket, "SO_PEERCRED"):
            cred = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
            _, peer_uid, _ = struct.unpack("3i", cred)
            return peer_uid == my_uid or peer_uid == 0
        if hasattr(os, "getpeereid"):
            peer_uid, _ = os.getpeereid(conn.fileno())
            return peer_uid == my_uid or peer_uid == 0
    except Exception:
        return False
    return True


class DesktopIPCServer:
    """
    Background daemon listener for local single-instance control and split-UI RPC.
    Uses strictly length-prefixed JSON over OS-native Named Pipes or Domain Sockets.
    """
    def __init__(self, message_handler: Callable[[Dict[str, Any]], Any]):
        self.message_handler = message_handler
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._running = False
        self._ipc_secret = secrets.token_urlsafe(32)

    def start(self):
        if self._running:
            return
        _write_ipc_secret(self._ipc_secret)
        self._running = True
        self._thread = threading.Thread(
            target=self._run_server,
            daemon=True,
            name="DesktopIPCServer"
        )
        self._thread.start()

    def _authenticate_and_dispatch(self, msg: Dict[str, Any]) -> Dict[str, Any]:
        provided = msg.get("_ipc_token")
        if not isinstance(provided, str) or not hmac.compare_digest(provided, self._ipc_secret):
            return {"status": "unauthorized", "error": "Invalid or missing IPC session secret."}

        clean_msg = {k: v for k, v in msg.items() if k != "_ipc_token"}
        if self.message_handler:
            try:
                handler_res = self.message_handler(clean_msg)
                if isinstance(handler_res, dict):
                    return handler_res
            except Exception as handler_err:
                print(f"[DesktopIPC] Error handling message: {handler_err}")
                return {"status": "error", "error": str(handler_err)}
        return {"status": "acknowledged"}

    def _run_server(self):
        if IS_WINDOWS:
            self._run_windows_pipe_server()
        else:
            self._run_posix_uds_server()

    def _run_windows_pipe_server(self):
        # Launch 4 concurrent acceptor threads so pipe instances are always ready
        # with zero microsecond gaps between back-to-back or concurrent RPC calls.
        workers = []
        for idx in range(4):
            t = threading.Thread(
                target=self._win_pipe_acceptor_loop,
                daemon=True,
                name=f"DesktopIPCWinAcceptor-{idx}"
            )
            t.start()
            workers.append(t)
        for t in workers:
            t.join()

    def _win_pipe_acceptor_loop(self):
        addr = get_ipc_address()
        while self._running:
            sa, sd_ptr = _build_pipe_security_attributes()
            sa_ref = ctypes.byref(sa) if sa is not None else None
            pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS
            h_pipe = _kernel32.CreateNamedPipeW(
                addr,
                PIPE_ACCESS_DUPLEX,
                pipe_mode,
                PIPE_UNLIMITED_INSTANCES,
                65536,
                65536,
                0,
                sa_ref,
            )
            if sd_ptr:
                _kernel32.LocalFree(sd_ptr)

            if h_pipe == INVALID_HANDLE_VALUE or not h_pipe:
                time.sleep(0.1)
                continue

            connected = _kernel32.ConnectNamedPipe(h_pipe, None)
            if not connected and _kernel32.GetLastError() != ERROR_PIPE_CONNECTED:
                _kernel32.CloseHandle(h_pipe)
                continue

            if not self._running:
                _kernel32.DisconnectNamedPipe(h_pipe)
                _kernel32.CloseHandle(h_pipe)
                break

            t = threading.Thread(
                target=self._handle_win_pipe_client,
                args=(h_pipe,),
                daemon=True,
                name="DesktopIPCWinClient"
            )
            t.start()

    def _handle_win_pipe_client(self, h_pipe):
        try:
            msg = _win_recv_frame(h_pipe)
            if msg is not None:
                resp = self._authenticate_and_dispatch(msg)
                _win_write_all(h_pipe, _encode_frame(resp))
        except Exception:
            pass
        finally:
            try:
                _kernel32.DisconnectNamedPipe(h_pipe)
            except Exception:
                pass
            try:
                _kernel32.CloseHandle(h_pipe)
            except Exception:
                pass

    def _run_posix_uds_server(self):
        addr = get_ipc_address()
        if os.path.exists(addr):
            try:
                os.unlink(addr)
            except Exception:
                pass

        old_umask = os.umask(0o077)
        try:
            self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self._sock.bind(addr)
            os.chmod(addr, 0o600)
            self._sock.listen(16)
            self._sock.settimeout(0.5)
        except Exception as e:
            print(f"[DesktopIPC] Could not initialize UDS listener on {addr}: {e}")
            self._running = False
            return
        finally:
            os.umask(old_umask)

        while self._running:
            try:
                conn, _ = self._sock.accept()
                t = threading.Thread(
                    target=self._handle_posix_client,
                    args=(conn,),
                    daemon=True,
                    name="DesktopIPCUDSClient"
                )
                t.start()
            except socket.timeout:
                continue
            except Exception:
                if not self._running:
                    break
                time.sleep(0.1)

    def _handle_posix_client(self, conn: socket.socket):
        try:
            conn.settimeout(5.0)
            if not _verify_posix_peer_uid(conn):
                return
            msg = _posix_recv_frame(conn)
            if msg is not None:
                resp = self._authenticate_and_dispatch(msg)
                conn.sendall(_encode_frame(resp))
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def stop(self):
        self._running = False
        if IS_WINDOWS:
            # Poke all ConnectNamedPipe acceptors so listener threads wake cleanly
            for _ in range(4):
                try:
                    h = _kernel32.CreateFileW(
                        get_ipc_address(),
                        GENERIC_READ | GENERIC_WRITE,
                        0,
                        None,
                        OPEN_EXISTING,
                        0,
                        None,
                    )
                    if h and h != INVALID_HANDLE_VALUE:
                        _kernel32.CloseHandle(h)
                except Exception:
                    pass
        else:
            if self._sock:
                try:
                    self._sock.close()
                except Exception:
                    pass
                self._sock = None
            addr = get_ipc_address()
            if os.path.exists(addr):
                try:
                    os.unlink(addr)
                except Exception:
                    pass


def send_ipc_request(message: Dict[str, Any], timeout: float = 10.0) -> Optional[Dict[str, Any]]:
    """
    Sends an authenticated JSON request to the running TrackerControl primary instance
    via Named Pipe or Domain Socket and returns the response dict, or None if unreachable.
    """
    if not isinstance(message, dict):
        return None

    secret = _read_ipc_secret()
    if not secret:
        return None

    signed_msg = dict(message)
    signed_msg["_ipc_token"] = secret
    frame = _encode_frame(signed_msg)

    addr = get_ipc_address()
    if IS_WINDOWS:
        h_pipe = INVALID_HANDLE_VALUE
        deadline = time.time() + max(0.5, timeout)
        while time.time() < deadline:
            h_pipe = _kernel32.CreateFileW(
                addr,
                GENERIC_READ | GENERIC_WRITE,
                0,
                None,
                OPEN_EXISTING,
                0,
                None,
            )
            if h_pipe and h_pipe != INVALID_HANDLE_VALUE:
                break
            err = _kernel32.GetLastError()
            if err == ERROR_PIPE_BUSY:
                _kernel32.WaitNamedPipeW(addr, 250)
            else:
                time.sleep(0.05)

        if not h_pipe or h_pipe == INVALID_HANDLE_VALUE:
            return None
        try:
            if not _win_write_all(h_pipe, frame):
                return None
            return _win_recv_frame(h_pipe)
        except Exception:
            return None
        finally:
            _kernel32.CloseHandle(h_pipe)
    else:
        if not os.path.exists(addr):
            return None
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(timeout)
            sock.connect(addr)
            sock.sendall(frame)
            return _posix_recv_frame(sock)
        except Exception:
            return None
        finally:
            try:
                sock.close()
            except Exception:
                pass


def send_ipc_message(message: Dict[str, Any], timeout: float = 2.0) -> bool:
    """
    Sends a command to the running TrackerControl primary instance via Named Pipe or Domain Socket.
    Returns True if successfully delivered, False otherwise.
    """
    resp = send_ipc_request(message, timeout=timeout)
    return isinstance(resp, dict) and resp.get("status") != "unauthorized"
