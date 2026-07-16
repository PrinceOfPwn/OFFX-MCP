from __future__ import annotations

import os
import select
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path

try:
    import paramiko
except ImportError:
    VENDOR_DIR = Path(__file__).resolve().parent / "_vendor"
    if VENDOR_DIR.exists():
        sys.path.insert(0, str(VENDOR_DIR))
    import paramiko


# ─────────────────────────────────────────────
# SSH Connection Settings (all from environment — no hardcoded values)
# ─────────────────────────────────────────────

SSH_KEY = Path(
    os.path.expandvars(
        os.environ.get("OFFX_SSH_KEY", r"%USERPROFILE%\.offx\ssh_key")
    )
)
SSH_KEY_FALLBACKS = (
    Path(os.path.expandvars(os.environ.get("OFFX_SSH_KEY_FALLBACK_1", r"%USERPROFILE%\.offx\ssh_key_fallback1"))),
    Path(os.path.expandvars(os.environ.get("OFFX_SSH_KEY_FALLBACK_2", r"%USERPROFILE%\.offx\ssh_key_fallback2"))),
)
SSH_HOST = os.environ.get("OFFX_SSH_HOST", "")
SSH_PORT = int(os.environ.get("OFFX_SSH_PORT", "22"))
SSH_USER = os.environ.get("OFFX_SSH_USER", "ubuntu")
REMOTE_CMD = os.environ.get(
    "OFFX_REMOTE_MCP_CMD",
    (
        "sudo docker exec -i "
        "-e OFFX_WORKSPACE_ROOT=/opt/offx/workspace "
        "-e OFFX_EXPECTED_EGRESS_IP=${OFFX_EXPECTED_EGRESS_IP} "
        "-e OFFX_FORBIDDEN_EGRESS_IP=${OFFX_FORBIDDEN_EGRESS_IP} "
        "offx-kali "
        "python3 /opt/offx/offx_mcp/main.py --transport stdio"
    ),
)

STARTUP_LOCK = Path(os.path.expandvars(r"%USERPROFILE%\.offx\tmp\mcp_bridge_startup.lock"))


@contextmanager
def _startup_lock(timeout: float = 20.0):
    """Serialize SSH/docker-exec startup across concurrent agents."""
    STARTUP_LOCK.parent.mkdir(parents=True, exist_ok=True)
    fh = STARTUP_LOCK.open("a+b")
    deadline = time.monotonic() + timeout
    try:
        if os.name == "nt":
            import msvcrt

            while True:
                try:
                    fh.seek(0)
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("timed out waiting for mcp bridge startup lock")
                    time.sleep(0.1)
            try:
                yield
            finally:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            while True:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("timed out waiting for mcp bridge startup lock")
                    time.sleep(0.1)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    finally:
        fh.close()


def _load_private_key(path: Path) -> paramiko.PKey:
    paths = (path, *SSH_KEY_FALLBACKS)
    loaders = (
        paramiko.Ed25519Key.from_private_key_file,
        paramiko.RSAKey.from_private_key_file,
        paramiko.ECDSAKey.from_private_key_file,
    )
    last_error: Exception | None = None
    for candidate in paths:
        if not candidate.exists():
            continue
        for loader in loaders:
            try:
                return loader(str(candidate))
            except Exception as exc:  # pragma: no cover - loader fallback
                last_error = exc
    raise RuntimeError(f"unable to load SSH private key from configured paths: {last_error}")


def _pump_stdin(channel: paramiko.Channel) -> None:
    source = sys.stdin.buffer
    try:
        while True:
            chunk = source.read1(65536)
            if not chunk:
                try:
                    channel.shutdown_write()
                except Exception:
                    pass
                break
            channel.sendall(chunk)
    except Exception:
        try:
            channel.shutdown_write()
        except Exception:
            pass


def _pump_stdout(channel: paramiko.Channel) -> int:
    stdout = sys.stdout.buffer
    stderr = sys.stderr.buffer
    while True:
        ready, _, _ = select.select([channel], [], [], 0.5)
        if channel in ready:
            if channel.recv_ready():
                data = channel.recv(65536)
                if data:
                    stdout.write(data)
                    stdout.flush()
            if channel.recv_stderr_ready():
                data = channel.recv_stderr(65536)
                if data:
                    stderr.write(data)
                    stderr.flush()
        if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
            break
    return channel.recv_exit_status()


def main() -> int:
    if not SSH_HOST:
        sys.stderr.write("MCP Bridge Error: OFFX_SSH_HOST is not set. Please configure your .env file.\n")
        return 1

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    stage = "load private key"
    try:
        key = _load_private_key(SSH_KEY)
        with _startup_lock():
            stage = f"connect {SSH_USER}@{SSH_HOST}:{SSH_PORT}"
            client.connect(
                hostname=SSH_HOST,
                port=SSH_PORT,
                username=SSH_USER,
                pkey=key,
                allow_agent=False,
                look_for_keys=False,
                timeout=10,
                banner_timeout=15,
                auth_timeout=15,
            )
            stage = "open SSH session"
            transport = client.get_transport()
            if transport is None:
                raise RuntimeError("SSH transport unavailable")
            transport.set_keepalive(15)
            channel = transport.open_session(timeout=15)
            stage = "start remote MCP command"
            channel.exec_command(REMOTE_CMD)
        stage = "proxy stdio"
        writer = threading.Thread(target=_pump_stdin, args=(channel,), daemon=True)
        writer.start()
        return _pump_stdout(channel)
    except Exception as exc:
        sys.stderr.write(f"MCP Bridge Error at {stage}: {type(exc).__name__}: {exc}\n")
        return 1
    finally:
        client.close()


if __name__ == "__main__":
    raise SystemExit(main())
