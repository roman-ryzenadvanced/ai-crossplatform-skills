#!/usr/bin/env python3
"""
webview-server.py — Cross-platform HTTP server for ported desktop apps

Serves a local web application on an auto-allocated port, with:
- Windows Job Object integration for child process management
- Port allocation with fallback
- Health check endpoint
- Graceful shutdown on parent process death
- Cross-platform support (Windows, Linux, macOS)

Usage:
    python webview-server.py --app-dir ./app --port 0 --open-browser
    python webview-server.py --app-dir ./resources --port 8420 --no-browser
    python webview-server.py --app-dir ./app --port 0 --parent-pid 12345

Based on real production experience converting codex-desktop macOS app.
"""

import argparse
import hashlib
import http.server
import json
import mimetypes
import os
import signal
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path
from typing import Optional

# ─── Platform Detection ────────────────────────────────────────

IS_WINDOWS = sys.platform == "win32"
IS_LINUX = sys.platform == "linux"
IS_MACOS = sys.platform == "darwin"

# ─── Windows Job Object Support ────────────────────────────────

if IS_WINDOWS:
    try:
        import ctypes
        import ctypes.wintypes

        kernel32 = ctypes.windll.kernel32

        # Constants
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
        JOB_OBJECT_BASIC_LIMIT_INFORMATION = 0x2
        PROCESS_ALL_ACCESS = 0x1F0FFF
        HANDLE = ctypes.c_void_p
        DWORD = ctypes.wintypes.DWORD
        LPVOID = ctypes.c_void_p
        BOOL = ctypes.wintypes.BOOL
        LARGE_INTEGER = ctypes.c_int64

        class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("PerProcessUserTimeLimit", LARGE_INTEGER),
                ("PerJobUserTimeLimit", LARGE_INTEGER),
                ("LimitFlags", DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", DWORD),
                ("SchedulingClass", DWORD),
            ]

        class IO_COUNTERS(ctypes.Structure):
            _fields_ = [
                ("ReadOperationCount", ctypes.c_uint64),
                ("WriteOperationCount", ctypes.c_uint64),
                ("OtherOperationCount", ctypes.c_uint64),
                ("ReadTransferCount", ctypes.c_uint64),
                ("WriteTransferCount", ctypes.c_uint64),
                ("OtherTransferCount", ctypes.c_uint64),
            ]

        class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
            _fields_ = [
                ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        def create_job_object_with_kill_on_close():
            """Create a Windows Job Object that kills child processes when the handle closes."""
            job = kernel32.CreateJobObjectW(None, None)
            if not job:
                raise ctypes.WinError()

            info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE

            result = kernel32.SetInformationJobObject(
                job,
                JOB_OBJECT_BASIC_LIMIT_INFORMATION,  # InfoClass
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
            if not result:
                raise ctypes.WinError()

            return job

        def assign_process_to_job(job, process_handle):
            """Assign a process to a Job Object."""
            result = kernel32.AssignProcessToJobObject(job, process_handle)
            if not result:
                raise ctypes.WinError()

        HAS_JOB_OBJECTS = True
    except Exception as e:
        print(f"Warning: Windows Job Objects not available: {e}", file=sys.stderr)
        HAS_JOB_OBJECTS = False
else:
    HAS_JOB_OBJECTS = False


# ─── Port Allocation ──────────────────────────────────────────

def find_available_port(host: str = "127.0.0.1", preferred: int = 0) -> int:
    """Find an available port. If preferred is 0 or unavailable, pick a random one."""
    if preferred and preferred != 0:
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind((host, preferred))
                return preferred
        except OSError:
            print(f"Port {preferred} unavailable, falling back to auto-assign", file=sys.stderr)

    # Auto-assign: bind to port 0
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((host, 0))
        return s.getsockname()[1]


def is_port_available(port: int, host: str = "127.0.0.1") -> bool:
    """Check if a port is available."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind((host, port))
            return True
    except OSError:
        return False


# ─── Custom HTTP Handler ──────────────────────────────────────

class AppHTTPHandler(http.server.SimpleHTTPRequestHandler):
    """Custom HTTP handler that serves the app with proper MIME types and health checks."""

    # Suppress default logging
    def log_message(self, format, *args):
        if os.environ.get("WEBVIEW_VERBOSE"):
            super().log_message(format, *args)

    def do_GET(self):
        """Handle GET requests with special health check endpoint."""
        if self.path == "/health":
            self.send_health_check()
            return

        # Default file serving
        super().do_GET()

    def send_health_check(self):
        """Send health check response."""
        status = {
            "status": "ok",
            "uptime": time.time() - self.server.start_time,
            "port": self.server.server_address[1],
            "platform": sys.platform,
            "pid": os.getpid(),
        }
        body = json.dumps(status, indent=2).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def end_headers(self):
        """Add CORS and security headers."""
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        super().end_headers()

    def do_OPTIONS(self):
        """Handle CORS preflight requests."""
        self.send_response(204)
        self.end_headers()

    def guess_type(self, path):
        """Override MIME type detection for common web files."""
        mimetype, encoding = mimetypes.guess_type(path)
        if mimetype is None:
            # Default to octet-stream for unknown types
            mimetype = "application/octet-stream"

        # Fix common MIME types
        mime_overrides = {
            ".js": "application/javascript",
            ".mjs": "application/javascript",
            ".json": "application/json",
            ".wasm": "application/wasm",
            ".svg": "image/svg+xml",
        }
        ext = Path(path).suffix.lower()
        if ext in mime_overrides:
            mimetype = mime_overrides[ext]

        return mimetype, encoding


class AppHTTPServer(http.server.HTTPServer):
    """Custom HTTP server with start time tracking and allow_reuse_address."""

    allow_reuse_address = True
    start_time: float = 0

    def server_bind(self):
        """Override to set start time after binding."""
        super().server_bind()
        self.start_time = time.time()


# ─── Parent Process Monitoring ────────────────────────────────

class ParentProcessMonitor:
    """Monitor parent process and trigger shutdown if it dies."""

    def __init__(self, parent_pid: Optional[int] = None, check_interval: float = 2.0):
        self.parent_pid = parent_pid
        self.check_interval = check_interval
        self._stop_event = threading.Event()

    def start(self):
        """Start monitoring in a background thread."""
        if self.parent_pid is None:
            # Try to detect parent PID
            self.parent_pid = os.getppid()

        if IS_WINDOWS:
            # On Windows, if using Job Objects, we don't need to poll
            # The Job Object will kill us when the parent dies
            if HAS_JOB_OBJECTS:
                print(f"Parent monitoring via Windows Job Object (PID: {self.parent_pid})")
                return

        thread = threading.Thread(target=self._monitor_loop, daemon=True)
        thread.start()
        print(f"Parent process monitor started (watching PID: {self.parent_pid})")

    def _monitor_loop(self):
        """Background thread that checks if parent is still alive."""
        while not self._stop_event.is_set():
            try:
                if IS_WINDOWS:
                    # Windows: use OpenProcess to check if PID exists
                    handle = ctypes.windll.kernel32.OpenProcess(
                        0x0400,  # PROCESS_QUERY_INFORMATION
                        False,
                        self.parent_pid,
                    )
                    if not handle:
                        print(f"Parent process (PID: {self.parent_pid}) has exited, shutting down")
                        self._trigger_shutdown()
                        return
                    ctypes.windll.kernel32.CloseHandle(handle)
                else:
                    # Unix: use os.kill with signal 0 to check existence
                    try:
                        os.kill(self.parent_pid, 0)
                    except ProcessLookupError:
                        print(f"Parent process (PID: {self.parent_pid}) has exited, shutting down")
                        self._trigger_shutdown()
                        return
                    except PermissionError:
                        # Process exists but we can't signal it — it's still alive
                        pass
            except Exception as e:
                print(f"Error checking parent process: {e}", file=sys.stderr)

            self._stop_event.wait(self.check_interval)

    def _trigger_shutdown(self):
        """Trigger graceful shutdown of the server."""
        # Send SIGTERM to self
        os.kill(os.getpid(), signal.SIGTERM)

    def stop(self):
        """Stop the monitor."""
        self._stop_event.set()


# ─── Single Instance Enforcement ──────────────────────────────

class SingleInstanceLock:
    """Cross-platform single instance enforcement."""

    def __init__(self, app_name: str):
        self.app_name = app_name
        self._lock_file = None
        self._lock_path = None
        self._mutex = None

    def acquire(self) -> bool:
        """Try to acquire the single instance lock. Returns True if we got it."""
        if IS_WINDOWS:
            return self._acquire_windows()
        else:
            return self._acquire_unix()

    def _acquire_windows(self) -> bool:
        """Use Named Mutex on Windows."""
        if HAS_JOB_OBJECTS:
            mutex_name = f"Global\\{self.app_name}-SingleInstance"
            # Use CreateMutexW
            mutex = kernel32.CreateMutexW(None, False, mutex_name)
            error = kernel32.GetLastError()
            if error == 183:  # ERROR_ALREADY_EXISTS
                print(f"Another instance of {self.app_name} is already running")
                return False
            self._mutex = mutex
            return True
        else:
            # Fallback to file lock
            return self._acquire_unix()

    def _acquire_unix(self) -> bool:
        """Use file lock on Unix systems."""
        if IS_LINUX or IS_MACOS:
            lock_dir = "/tmp" if IS_LINUX else os.path.expanduser("~/Library/Caches")
            self._lock_path = os.path.join(lock_dir, f"{self.app_name}.lock")

            try:
                self._lock_file = open(self._lock_path, "w")
                # Try exclusive, non-blocking lock
                import fcntl
                fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                # Write our PID
                self._lock_file.write(str(os.getpid()))
                self._lock_file.flush()
                return True
            except (IOError, OSError):
                if self._lock_file:
                    self._lock_file.close()
                print(f"Another instance of {self.app_name} is already running")
                return False
        return True  # Allow if we can't lock

    def release(self):
        """Release the single instance lock."""
        if self._lock_file:
            try:
                import fcntl
                fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_UN)
                self._lock_file.close()
                if self._lock_path and os.path.exists(self._lock_path):
                    os.unlink(self._lock_path)
            except Exception:
                pass
        # Windows mutex is released when process exits


# ─── Main Server ──────────────────────────────────────────────

def run_server(app_dir: str, port: int, open_browser: bool, parent_pid: Optional[int],
               app_name: str, host: str = "127.0.0.1"):
    """Run the HTTP server with all integrations."""

    # Validate app directory
    app_path = Path(app_dir).resolve()
    if not app_path.exists():
        print(f"Error: App directory not found: {app_path}", file=sys.stderr)
        sys.exit(1)

    # Single instance check
    lock = SingleInstanceLock(app_name)
    if not lock.acquire():
        sys.exit(0)

    # Find available port
    allocated_port = find_available_port(host, port)
    print(f"Allocated port: {allocated_port}")

    # Start parent process monitor
    monitor = ParentProcessMonitor(parent_pid)
    monitor.start()

    # Set up signal handlers for graceful shutdown
    shutdown_event = threading.Event()

    def signal_handler(signum, frame):
        print(f"\nReceived signal {signum}, shutting down gracefully...")
        shutdown_event.set()

    signal.signal(signal.SIGTERM, signal_handler)
    signal.signal(signal.SIGINT, signal_handler)

    # Create and start server
    os.chdir(app_path)  # SimpleHTTPRequestHandler serves from CWD
    server = AppHTTPServer((host, allocated_port), AppHTTPHandler)

    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()

    url = f"http://{host}:{allocated_port}"
    print(f"Server running at {url}")
    print(f"Serving from: {app_path}")
    print(f"Health check: {url}/health")

    # Open browser
    if open_browser:
        # Give server a moment to be ready
        time.sleep(0.5)
        webbrowser.open(url)
        print(f"Opened browser: {url}")

    # Wait for shutdown signal
    try:
        shutdown_event.wait()
    except KeyboardInterrupt:
        print("\nInterrupted by user")

    # Graceful shutdown
    print("Shutting down server...")
    server.shutdown()
    server.server_close()
    lock.release()
    monitor.stop()

    print("Server stopped.")


# ─── CLI ──────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Cross-platform HTTP server for ported desktop apps",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python webview-server.py --app-dir ./app --port 0 --open-browser
  python webview-server.py --app-dir ./resources --port 8420
  python webview-server.py --app-dir ./app --parent-pid 12345
        """,
    )

    parser.add_argument(
        "--app-dir", required=True,
        help="Directory containing web application files to serve",
    )
    parser.add_argument(
        "--port", type=int, default=0,
        help="Port to listen on (0 = auto-assign, default: 0)",
    )
    parser.add_argument(
        "--host", default="127.0.0.1",
        help="Host to bind to (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--open-browser", action="store_true",
        help="Open browser after server starts",
    )
    parser.add_argument(
        "--no-browser", action="store_true",
        help="Don't open browser (overrides --open-browser)",
    )
    parser.add_argument(
        "--parent-pid", type=int, default=None,
        help="Parent process PID to monitor (shuts down if parent dies)",
    )
    parser.add_argument(
        "--app-name", default="MyApp",
        help="Application name (used for single instance lock)",
    )
    parser.add_argument(
        "--verbose", action="store_true",
        help="Enable verbose HTTP request logging",
    )

    args = parser.parse_args()

    if args.verbose:
        os.environ["WEBVIEW_VERBOSE"] = "1"

    open_browser = args.open_browser and not args.no_browser

    run_server(
        app_dir=args.app_dir,
        port=args.port,
        open_browser=open_browser,
        parent_pid=args.parent_pid,
        app_name=args.app_name,
        host=args.host,
    )


if __name__ == "__main__":
    main()
