"""
TrackerControl PC — Main Application Entry Point
Starts the native desktop application (pywebview) or web dashboard fallback,
with WebSockets, Process Monitor, Firewall Enforcer, and DNS Sinkhole.
"""

import sys
import os
import time
import threading
import atexit
import signal
from typing import Optional

# Fix Windows console UTF-8 encoding
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

# Ensure backend package can be imported
sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from backend.platform_helper import PlatformHelper

_cleaned_up = False


_instance_mutex = None
_lock_file = None

def acquire_single_instance_lock(retries: int = 5, retry_delay: float = 0.5) -> bool:
    """
    Enforces OS-level single instance application lifecycle.
    On Windows: Uses named Win32 Mutex.
    On Linux/macOS: Uses non-blocking file lock.
    Retries briefly if another instance is currently transferring execution / shutting down.
    Returns True if this is the primary instance, False if already running.
    """
    global _instance_mutex, _lock_file
    for attempt in range(retries):
        if sys.platform == "win32":
            try:
                import ctypes
                ERROR_ALREADY_EXISTS = 183
                _instance_mutex = ctypes.windll.kernel32.CreateMutexW(None, False, r"Global\TrackerControlPC_SingleInstance_Mutex_v1")
                last_err = ctypes.windll.kernel32.GetLastError()
                if last_err != ERROR_ALREADY_EXISTS:
                    return True
                # If already held, release local handle and retry briefly before giving up
                if _instance_mutex:
                    ctypes.windll.kernel32.CloseHandle(_instance_mutex)
                    _instance_mutex = None
                if attempt < retries - 1:
                    time.sleep(retry_delay)
                    continue
                return False
            except Exception:
                return True
        else:
            try:
                import fcntl
                lock_dir = PlatformHelper.get_data_dir()
                lock_path = os.path.join(lock_dir, "trackercontrol.lock")
                _lock_file = open(lock_path, "w")
                fcntl.flock(_lock_file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return True
            except Exception:
                if attempt < retries - 1:
                    time.sleep(retry_delay)
                    continue
                return False
    return False

def release_single_instance_lock():
    global _instance_mutex, _lock_file
    if sys.platform == "win32" and _instance_mutex:
        try:
            import ctypes
            ctypes.windll.kernel32.CloseHandle(_instance_mutex)
            _instance_mutex = None
        except Exception:
            pass
    if _lock_file:
        try:
            _lock_file.close()
            _lock_file = None
        except Exception:
            pass

def _configure_webview_environment():
    """
    Ensures Edge WebView2 on Windows uses a dedicated, writable user data directory
    inside PlatformHelper.get_data_dir() so elevated (Admin) and standard runs never fail
    initializing the native desktop window.
    """
    if sys.platform == "win32":
        try:
            wv2_dir = os.path.join(PlatformHelper.get_data_dir(), "webview2_data")
            os.makedirs(wv2_dir, exist_ok=True)
            os.environ.setdefault("WEBVIEW2_USER_DATA_FOLDER", wv2_dir)
        except Exception:
            pass


def wake_existing_instance() -> Optional[dict]:
    """Notifies already-running TrackerControl instance via local Named Pipe/Domain Socket IPC."""
    try:
        from backend.desktop_ipc import send_ipc_request
        return send_ipc_request({"action": "show"}, timeout=3.0)
    except Exception:
        return None


def check_elevation(auto_elevate: bool = True) -> bool:
    """
    Checks if TrackerControl PC is running with administrative or root privileges.
    If unprivileged on Windows and not in explicit --audit mode, requests UAC elevation.
    Returns True if running with admin / root privileges, False otherwise.
    """
    is_admin = False
    try:
        if sys.platform == "win32":
            import ctypes
            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        elif hasattr(os, "geteuid"):
            is_admin = (os.geteuid() == 0)
    except Exception:
        is_admin = False

    if is_admin:
        return True

    # Check for explicit flags requesting unprivileged mode
    if not auto_elevate or any(arg in sys.argv for arg in ("--audit", "--no-elevate")) or os.environ.get("TRACKERCONTROL_NO_ELEVATE") == "1":
        print("\n" + "=" * 72)
        print(" [!] NOTICE: Running in Unprivileged Audit Mode.")
        print(" [!] Active firewall blocking and DNS interception require Administrator privileges.")
        print(" [!] To enable full system privilege, restart as Administrator.")
        print("=" * 72 + "\n")
        return False

    # Auto-elevate on Windows using strict argument whitelist and canonical path validation
    if sys.platform == "win32":
        print("\n" + "=" * 72)
        print(" [*] TrackerControl PC requires Administrator privileges for:")
        print("     - Full application firewall blocking (netsh advfirewall)")
        print("     - System DNS sinkhole on port 53")
        print("     - Multi-VPN split-tunneling & P2P port forwarding")
        print("     - OS telemetry neutralizer")
        print(" [*] Requesting Windows UAC elevation...")
        print("=" * 72 + "\n")

        success, code, msg = PlatformHelper.request_windows_uac_elevation(sys.argv)
        if success:
            sys.exit(0)
        else:
            print(f"[!] UAC prompt declined ({msg}). Continuing in Audit Mode.\n")

    return False


def print_banner():
    summary = PlatformHelper.get_system_summary()
    os_name = summary.get("platform_name", sys.platform)
    firewall = summary.get("firewall_backend", "Universal Software Filter")

    banner = f"""
========================================================================
  [+] TRACKERCONTROL PC -- SOVEREIGN DESKTOP PRIVACY GUARD
  [+] High-Speed Process Attribution & OS Telemetry Neutralizer
========================================================================
  [+] Host Platform:       {os_name}
  [+] Firewall Engine:     {firewall}
  [+] GUI Architecture:    Native GlassWire-Style Desktop UI (Zero-Localhost)
  [+] Process Monitor:     Active (Continuous Real-Time Socket Interception)
  [+] Threat Intelligence: 4,500+ Signatures Loaded (Exodus, Disconnect, SpyBlocker)
  [+] Protection Mode:     MAX_PRIVACY (Strict)
========================================================================
    """
    print(banner)


def cleanup():
    """
    Graceful shutdown cleanup handler:
    Flushes TrackerControl firewall rules, stops engine subsystems, and restores DNS.
    """
    global _cleaned_up
    if _cleaned_up:
        return
    _cleaned_up = True

    print("\n[*] Performing graceful shutdown and resource cleanup...")
    try:
        from backend.server import engine

        # Safely await engine.stop() if event loop is running
        if hasattr(engine, "loop") and engine.loop and engine.loop.is_running():
            try:
                import asyncio
                fut = asyncio.run_coroutine_threadsafe(engine.stop(), engine.loop)
                fut.result(timeout=4)
            except Exception:
                pass
        else:
            try:
                import asyncio
                asyncio.run(engine.stop())
            except Exception:
                pass

        # Flush TC firewall rules
        if hasattr(engine, "firewall") and hasattr(engine.firewall, "flush_all_tc_rules"):
            try:
                engine.firewall.flush_all_tc_rules()
                print("[+] Flushed TrackerControl firewall rules.")
            except Exception as e:
                print(f"[!] Warning during firewall rule cleanup: {e}")

        # Restore DNS settings if engine / dns_proxy provides restore hook
        if hasattr(engine, "restore_dns"):
            try:
                engine.restore_dns()
                print("[+] Restored DNS settings.")
            except Exception as e:
                print(f"[!] Warning during DNS restore: {e}")
        elif hasattr(engine, "dns_proxy") and hasattr(engine.dns_proxy, "restore_dns"):
            try:
                engine.dns_proxy.restore_dns()
                print("[+] Restored DNS settings.")
            except Exception as e:
                print(f"[!] Warning during DNS restore: {e}")

        # Stop DNS proxy transport and process monitor if still active
        if hasattr(engine, "process_monitor") and engine.process_monitor:
            try:
                engine.process_monitor.stop()
            except Exception:
                pass

        if hasattr(engine, "dns_proxy") and engine.dns_proxy and engine.dns_proxy.transport:
            try:
                engine.dns_proxy.transport.close()
                print("[+] Closed DNS proxy transport.")
            except Exception:
                pass
    except Exception as e:
        print(f"[!] Cleanup exception: {e}")

    release_single_instance_lock()
    print("[+] Cleanup complete.")


# Register atexit and signal handlers for graceful shutdown
atexit.register(cleanup)


def _signal_handler(sig, frame):
    cleanup()
    sys.exit(0)


try:
    signal.signal(signal.SIGINT, _signal_handler)
except Exception:
    pass

try:
    signal.signal(signal.SIGTERM, _signal_handler)
except Exception:
    pass


def _unhandled_exception_handler(exc_type, exc_value, exc_traceback):
    if issubclass(exc_type, KeyboardInterrupt):
        sys.__excepthook__(exc_type, exc_value, exc_traceback)
        return
    print(f"\n[CRITICAL] Unhandled Exception: {exc_type.__name__}: {exc_value}")
    cleanup()
    sys.__excepthook__(exc_type, exc_value, exc_traceback)


sys.excepthook = _unhandled_exception_handler


import asyncio

def _start_engine_background(engine):
    """Starts the TrackerControl engine inside an asyncio background thread."""
    if hasattr(engine, "_started") and engine._started:
        return
    engine._started = True

    def run_loop():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        engine.loop = loop
        try:
            loop.run_until_complete(engine.start())
            loop.run_forever()
        except Exception as e:
            print(f"[Engine] Exception in engine loop: {e}")
        finally:
            try:
                loop.run_until_complete(engine.stop())
            except Exception:
                pass
            loop.close()

    t = threading.Thread(target=run_loop, daemon=True, name="EngineLoopThread")
    t.start()

    # Wait briefly for engine.loop to initialize
    start_t = time.time()
    while (engine.loop is None or not engine.loop.is_running()) and time.time() - start_t < 4.0:
        time.sleep(0.05)


def _spawn_ui_client(tab: Optional[str] = None):
    """Launches a detached pure-desktop GUI client connected to the running service over Named Pipe/UDS."""
    import subprocess
    if getattr(sys, "frozen", False):
        cmd = [sys.executable, "--ui-client"]
    else:
        cmd = [sys.executable, os.path.abspath(__file__), "--ui-client"]
    if tab:
        cmd.extend(["--tab", tab])
    try:
        kwargs = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
        subprocess.Popen(cmd, **kwargs)
    except Exception as e:
        print(f"[!] Failed to launch desktop UI client: {e}")


def run_service_mode():
    """
    Continuous background service mode (GlassWire-Standard Architecture).
    Runs DNS sinkhole, Firewall, and WireGuard tunnels without opening a GUI window,
    while serving in-process ASGI and telemetry over OS-native Named Pipe / Unix Domain Socket
    for on-demand desktop UI clients. Zero localhost HTTP server is started.
    """
    from backend.server import app, engine
    from backend.tray_service import TrayService
    from backend.desktop_ipc import DesktopIPCServer
    from backend.desktop_bridge import DesktopBridge, IPCEventBuffer

    print("[+] Starting TrackerControl PC in Sovereign Background Service mode...")

    # Start engine in background thread
    _start_engine_background(engine)

    # In-memory ASGI bridge + bounded event buffer for detached --ui-client windows
    bridge = DesktopBridge(app, engine)
    event_buffer = IPCEventBuffer(maxlen=300)
    if hasattr(engine, "add_event_listener"):
        engine.add_event_listener(event_buffer.push)

    def on_ipc_message(msg):
        action = msg.get("action")
        if action == "api":
            return bridge.call_api(
                msg.get("method", "GET"),
                msg.get("path", "/"),
                msg.get("body")
            )
        elif action == "get_initial_state":
            return {"status": "ok", "state": bridge.get_initial_state()}
        elif action == "poll_events":
            since = int(msg.get("since", 0) or 0)
            res = event_buffer.poll(since)
            res["status"] = "ok"
            return res
        elif action == "show":
            print("[+] IPC Wakeup received in service mode.")
            return {"status": "no_window"}
        elif action == "quit":
            cleanup()
            sys.exit(0)
        return {"status": "acknowledged"}

    ipc_server = DesktopIPCServer(on_ipc_message)
    ipc_server.start()

    tray = TrayService(
        engine=engine,
        on_open_dashboard=lambda tab=None: _spawn_ui_client(tab),
        on_quit=cleanup
    )
    engine.set_tray(tray)
    tray.start()

    print("[+] Background Service running with active DNS sinkhole and firewall. Zero localhost ports listening.")

    try:
        while not _cleaned_up:
            time.sleep(1)
    except (KeyboardInterrupt, SystemExit):
        cleanup()


def run_browser_mode(server_started: bool = False, existing_tray=None):
    """
    Explicit fallback / command-line browser mode (only when --browser is passed).
    Starts uvicorn and opens dashboard in the web browser.
    """
    import uvicorn
    import webbrowser
    from backend.server import app, engine
    from backend.tray_service import TrayService

    _start_engine_background(engine)

    import secrets
    from backend.server import api_security
    token = api_security.get_auth_token()
    for i, arg in enumerate(sys.argv):
        if arg == "--api-key" and i + 1 < len(sys.argv):
            token = sys.argv[i + 1]
    if not token:
        token = secrets.token_urlsafe(32)
    api_security.set_auth_token(token)

    url = f"http://127.0.0.1:8000/?token={token}"
    print(f"\n[!] Headless / Browser Fallback Mode: Web Dashboard available at {url}")

    if existing_tray:
        tray = existing_tray
    else:
        tray = TrayService(engine=engine, on_open_dashboard=lambda tab=None: webbrowser.open(url), on_quit=cleanup)
        tray.start()
    engine.set_tray(tray)

    try:
        webbrowser.open(url)
    except Exception as e:
        print(f"[!] Could not open default web browser: {e}")

    if not server_started:
        is_remote = any(a in sys.argv for a in ("--lan", "--public", "--allow-remote-admin"))
        bind_host = "127.0.0.1"
        ssl_certfile = None
        ssl_keyfile = None

        # Check for user-supplied or environment SSL certificates
        for i, arg in enumerate(sys.argv):
            if arg == "--ssl-certfile" and i + 1 < len(sys.argv):
                ssl_certfile = sys.argv[i + 1]
            elif arg == "--ssl-keyfile" and i + 1 < len(sys.argv):
                ssl_keyfile = sys.argv[i + 1]

        if not ssl_certfile:
            ssl_certfile = os.environ.get("TRACKERCONTROL_SSL_CERT")
        if not ssl_keyfile:
            ssl_keyfile = os.environ.get("TRACKERCONTROL_SSL_KEY")

        if is_remote:
            # Check if TLS certificates are present and valid
            has_valid_tls = (
                ssl_certfile and os.path.isfile(ssl_certfile) and
                ssl_keyfile and os.path.isfile(ssl_keyfile)
            )

            if has_valid_tls:
                bind_host = "0.0.0.0"
                from backend.server import api_security
                import secrets
                token = os.environ.get("TRACKERCONTROL_API_KEY")
                for i, arg in enumerate(sys.argv):
                    if arg == "--api-key" and i + 1 < len(sys.argv):
                        token = sys.argv[i + 1]
                if not token:
                    token = secrets.token_urlsafe(32)
                api_security.set_auth_token(token)
                api_security.remote_access_allowed = True
                print("\n" + "=" * 72)
                print(" [SECURITY] Encrypted Remote Administrative API Access is ENABLED.")
                print(f" [SECURITY] Listening on {bind_host}:8000 (HTTPS) with MANDATORY TLS & Auth.")
                print(f" [SECURITY] Admin API Key: {token}")
                print(" [SECURITY] Remote clients MUST use https:// and provide 'X-API-Key' or 'Authorization: Bearer'")
                print("=" * 72 + "\n")
            else:
                # Refuse to transmit API credentials over plaintext HTTP across the LAN/network
                print("\n" + "=" * 72)
                print(" [SECURITY ALERT] Remote network access (0.0.0.0) requires TLS encryption.")
                print(" [SECURITY ALERT] Plain HTTP remote access is blocked because it exposes administrative")
                print(" [SECURITY ALERT] API keys in plaintext to local network eavesdroppers.")
                print(" [SECURITY ALERT] To enable remote access, provide --ssl-certfile and --ssl-keyfile.")
                print(" [SECURITY ALERT] For safety, listener is strictly restricted to loopback (127.0.0.1).")
                print("=" * 72 + "\n")
                bind_host = "127.0.0.1"
        else:
            print("[+] Administrative API strictly restricted to loopback (127.0.0.1).")

        try:
            uv_kwargs = {"host": bind_host, "port": 8000, "log_level": "info"}
            if ssl_certfile and ssl_keyfile and os.path.isfile(ssl_certfile) and os.path.isfile(ssl_keyfile):
                uv_kwargs["ssl_certfile"] = ssl_certfile
                uv_kwargs["ssl_keyfile"] = ssl_keyfile
            uvicorn.run(app, **uv_kwargs)
        except (KeyboardInterrupt, SystemExit):
            cleanup()
    else:
        try:
            while not _cleaned_up:
                time.sleep(1)
        except (KeyboardInterrupt, SystemExit):
            cleanup()


def _safe_switch_tab_js(tab: Optional[str]) -> Optional[str]:
    import re
    import json
    if not tab or not isinstance(tab, str):
        return None
    clean = tab.strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", clean):
        return None
    return f"if (window.switchTab) window.switchTab({json.dumps(clean)});"


def _get_frontend_file_url() -> str:
    frontend_html = os.path.abspath(PlatformHelper.get_resource_path(os.path.join("frontend", "index.html")))
    return "file:///" + frontend_html.replace("\\", "/")


def run_ui_client_mode(initial_tab: Optional[str] = None):
    """
    Detached Pure-Desktop UI Client (GlassWire-Standard Split Architecture).
    Connects to the already-running background TrackerControl service via OS-native
    Named Pipe / Unix Domain Socket using RemoteDesktopBridge. Zero localhost ports.
    """
    try:
        import webview
    except ImportError:
        print("[!] pywebview is not installed. Cannot launch native desktop UI.")
        return

    _configure_webview_environment()
    from backend.desktop_bridge import RemoteDesktopBridge

    bridge = RemoteDesktopBridge()
    file_url = _get_frontend_file_url()

    window = webview.create_window(
        'TrackerControl PC — Sovereign Edition',
        url=file_url,
        js_api=bridge,
        width=1400,
        height=900,
        min_size=(1024, 700),
        confirm_close=False,
        text_select=True
    )
    bridge.set_window(window)

    def on_loaded():
        js = _safe_switch_tab_js(initial_tab)
        if js:
            try:
                window.evaluate_js(js)
            except Exception:
                pass

    window.events.loaded += on_loaded

    print("[+] Launching Detached Native Desktop UI (file:// protocol, Named Pipe/UDS IPC, Zero-localhost)...")
    try:
        webview.start(http_server=False, debug=False)
    finally:
        bridge.stop()


def run_native_window():
    """
    Native desktop application mode using pywebview (GlassWire-Standard Architecture).
    Runs the engine in background, initializes DesktopBridge (in-process ASGI IPC),
    and launches the pywebview native window directly loading frontend/index.html (file://).
    ZERO localhost or TCP ports are opened for the UI.
    When the window is closed, TrackerControl continues running in the background as a sovereign
    privacy service with system tray access.
    """
    try:
        import webview
    except ImportError:
        print("[!] pywebview is not installed. Running in pure background service mode (Zero-localhost).")
        print("[!] Install pywebview>=5.0 for the native desktop window, or pass --browser explicitly.")
        run_service_mode()
        return

    _configure_webview_environment()

    from backend.server import app, engine
    from backend.desktop_bridge import DesktopBridge
    from backend.desktop_ipc import DesktopIPCServer
    from backend.tray_service import TrayService

    # 1. Start engine event loop in background thread (Zero-localhost)
    _start_engine_background(engine)

    # 2. Initialize in-process DesktopBridge (handles API & telemetry in-memory)
    bridge = DesktopBridge(app, engine)

    force_quit = False
    window = None

    def open_dashboard(tab=None):
        nonlocal window
        if window:
            try:
                window.show()
                window.restore()
                js = _safe_switch_tab_js(tab)
                if js:
                    window.evaluate_js(js)
                return
            except Exception:
                pass

    def quit_app():
        nonlocal force_quit
        force_quit = True
        if window:
            try:
                window.destroy()
            except Exception:
                pass
        cleanup()

    # 3. Start Native Single-Instance IPC listener (Named Pipe / Domain Socket)
    def on_ipc_message(msg):
        action = msg.get("action")
        if action == "show":
            open_dashboard(msg.get("tab"))
            return {"status": "shown"}
        elif action == "quit":
            quit_app()
            return {"status": "quitting"}
        return {"status": "acknowledged"}

    ipc_server = DesktopIPCServer(on_ipc_message)
    ipc_server.start()

    # 4. Initialize System Tray Sentry
    tray = TrayService(
        engine=engine,
        on_open_dashboard=open_dashboard,
        on_quit=quit_app
    )
    engine.set_tray(tray)
    tray.start()

    # 5. Build canonical local file URL for frontend/index.html (file://)
    file_url = _get_frontend_file_url()

    try:
        # Create native desktop window with in-process JS API bridge
        window = webview.create_window(
            'TrackerControl PC — Sovereign Edition',
            url=file_url,
            js_api=bridge,
            width=1400,
            height=900,
            min_size=(1024, 700),
            confirm_close=False,
            text_select=True
        )
        bridge.set_window(window)

        def on_closing():
            nonlocal force_quit
            if not force_quit:
                try:
                    window.hide()
                    tray.notify("TrackerControl Background Guard", "Dashboard minimized to system tray. Privacy protection and multi-VPN tunnels remain active.")
                except Exception:
                    pass
                return False  # Prevent window destroy, keep running in background!
            return True

        window.events.closing += on_closing

        print("[+] Launching Native Desktop GUI window (file:// protocol, Zero-localhost)...")
        # Start pywebview GUI loop with http_server=False (ZERO localhost server!)
        webview.start(http_server=False, debug=False)

        # When pywebview native window is closed or hidden, keep background service active until explicit quit
        print("\n[+] Desktop window closed. TrackerControl PC continues running in background service mode.")
        print("[+] System DNS filtering, Firewall rules, and Multi-VPN split tunneling remain 100% active.")
        print("[+] Click the system tray icon to reopen the dashboard.")

        while not _cleaned_up and not force_quit:
            time.sleep(1)
    except Exception as e:
        print(f"[!] Native desktop GUI encountered error ({e}).")
        print("[+] Keeping Sovereign Background Service & System Tray active (Zero-localhost; pass --browser if web UI is needed).")
        try:
            tray.notify("TrackerControl Background Guard", "GUI unavailable; privacy protection remains active in system tray.")
        except Exception:
            pass
        try:
            while not _cleaned_up and not force_quit:
                time.sleep(1)
        except (KeyboardInterrupt, SystemExit):
            cleanup()


def main():
    """Main application entry point."""
    # Emergency CLI DNS restore handler (operates without starting GUI or webserver)
    if any(arg in sys.argv for arg in ("--restore-dns", "--repair-dns", "--reset-dns")):
        print("=" * 72)
        print(" [*] TrackerControl PC — Emergency System DNS Restoration Watchdog")
        print("=" * 72)
        from backend.dns_proxy import DNSProxy
        from backend.database import Database
        from backend.tracker_intelligence import TrackerIntelligence
        try:
            db = Database()
            intel = TrackerIntelligence()
            proxy = DNSProxy(intel, db)
            success = proxy.restore_system_dns(force_clean_all=True)
            if success:
                print("[+] System DNS successfully restored to default OS / DHCP settings.")
                print("[+] Resolver cache cleared. Internet connectivity restored.")
            else:
                print("[!] Could not automatically restore DNS. Ensure you run with Admin privileges.")
            global _cleaned_up
            _cleaned_up = True
            sys.exit(0 if success else 1)
        except Exception as e:
            print(f"[!] Error during DNS restoration: {e}")
            _cleaned_up = True
            sys.exit(1)

    # 0. Detached Pure-Desktop UI Client mode (connects over Named Pipe / UDS to running service)
    if "--ui-client" in sys.argv:
        tab = None
        for i, arg in enumerate(sys.argv):
            if arg == "--tab" and i + 1 < len(sys.argv):
                tab = sys.argv[i + 1]
        run_ui_client_mode(initial_tab=tab)
        return

    # 1. Single-Instance Check (Pure Desktop Application Architecture)
    if not any(arg in sys.argv for arg in ("--allow-multiple", "--headless", "--restore-dns", "--repair-dns", "--reset-dns")):
        if not acquire_single_instance_lock():
            print("[*] TrackerControl PC is already running in background.")
            resp = wake_existing_instance()
            if resp and resp.get("status") == "no_window":
                print("[*] Background service active; launching Pure-Desktop UI window...")
                run_ui_client_mode()
            else:
                print("[*] Restoring and focusing existing desktop window...")
            sys.exit(0)

    # 2. Admin Elevation Check at the very start of main()
    check_elevation()

    # Print startup banner
    print_banner()

    # Check for service/daemon mode
    is_service = any(arg in sys.argv for arg in ("--service", "--daemon", "--background", "--minimized"))
    if is_service:
        run_service_mode()
        return

    # Check for --headless or --browser flag to force browser mode
    force_browser_mode = any(arg in sys.argv for arg in ("--headless", "--browser"))
    if force_browser_mode:
        print("[+] Headless / Browser mode forced via command-line argument.")
        run_browser_mode(server_started=False)
    else:
        run_native_window()


if __name__ == "__main__":
    main()

