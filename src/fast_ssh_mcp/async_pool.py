from __future__ import annotations

import asyncio
import codecs
from collections import deque
from collections.abc import Callable
from datetime import datetime
import os
from pathlib import Path
import threading
import time
from typing import Any

import asyncssh


class AsyncSshPool:
    """Thread-safe asyncssh connection pool running on a background event loop."""

    def __init__(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(
            target=self._run_loop,
            name="fast-ssh-mcp-asyncssh-loop",
            daemon=True,
        )
        self._thread.start()
        self._conns: dict[tuple[Any, ...], asyncssh.SSHClientConnection] = {}
        self._conn_locks: dict[tuple[Any, ...], asyncio.Lock] = {}
        self._closed = False

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True

        async def _close_all() -> None:
            for conn in list(self._conns.values()):
                try:
                    conn.close()
                except Exception:
                    pass
            self._conns.clear()

        if self._loop.is_running():
            fut = asyncio.run_coroutine_threadsafe(_close_all(), self._loop)
            try:
                fut.result(timeout=3.0)
            except Exception:
                pass
            self._loop.call_soon_threadsafe(self._loop.stop)
            self._thread.join(timeout=3.0)

    def submit(self, coro: Any) -> Any:
        return asyncio.run_coroutine_threadsafe(coro, self._loop)

    def run_sync(self, coro: Any, timeout: float | None = None) -> Any:
        fut = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return fut.result(timeout=timeout)

    @staticmethod
    def can_handle(connection: Any) -> bool:
        return not getattr(connection, "extra_ssh_args", None)

    @staticmethod
    def _conn_key(connection: Any) -> tuple[Any, ...]:
        return (
            connection.target,
            connection.port,
            connection.identity_file,
            connection.known_hosts_file,
            connection.strict_host_key_checking,
        )

    async def get_connection(self, connection: Any) -> asyncssh.SSHClientConnection:
        key = self._conn_key(connection)
        lock = self._conn_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._conn_locks[key] = lock

        async with lock:
            conn = self._conns.get(key)
            if conn is not None and not conn.is_closed():
                return conn

            kwargs: dict[str, Any] = {
                "keepalive_interval": 30,
                "keepalive_count_max": 3,
            }
            if connection.port is not None:
                kwargs["port"] = connection.port
            if connection.identity_file is not None:
                kwargs["client_keys"] = [connection.identity_file]
            if connection.strict_host_key_checking in {"no", "off"}:
                kwargs["known_hosts"] = None
            elif connection.known_hosts_file is not None:
                kwargs["known_hosts"] = connection.known_hosts_file

            conn = await asyncssh.connect(connection.target, **kwargs)
            self._conns[key] = conn
            return conn

    def invalidate(self, connection: Any) -> None:
        key = self._conn_key(connection)

        async def _drop() -> None:
            conn = self._conns.pop(key, None)
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

        if self._loop.is_running():
            try:
                asyncio.run_coroutine_threadsafe(_drop(), self._loop).result(timeout=1.0)
            except Exception:
                pass

    def run_command(
        self,
        connection: Any,
        remote_command: str,
        *,
        input_text: str | None = None,
        timeout: float | None = None,
        tty: bool = False,
    ) -> dict[str, Any]:
        async def _exec() -> dict[str, Any]:
            start = time.monotonic()
            conn = await self.get_connection(connection)
            run_kwargs: dict[str, Any] = {
                "check": False,
                "encoding": None,
            }
            if input_text is not None:
                run_kwargs["input"] = input_text.encode("utf-8")
            if tty:
                run_kwargs["term_type"] = "xterm-256color"

            timed_out = False
            exit_code: int | None = None
            term_signal: int | None = None
            stdout_bytes = b""
            stderr_bytes = b""

            try:
                coro = conn.run(remote_command, **run_kwargs)
                res = await (asyncio.wait_for(coro, timeout=timeout) if timeout is not None else coro)
                stdout_bytes = res.stdout or b""
                stderr_bytes = res.stderr or b""
                exit_code = res.exit_status
                if res.exit_signal is not None:
                    term_signal = res.exit_signal[0] if isinstance(res.exit_signal, tuple) else None
            except asyncio.TimeoutError:
                timed_out = True
            except (asyncssh.ConnectionLost, asyncssh.DisconnectError, BrokenPipeError, OSError):
                # Drop stale connection and retry once on a fresh connection.
                self._conns.pop(self._conn_key(connection), None)
                conn = await self.get_connection(connection)
                coro = conn.run(remote_command, **run_kwargs)
                try:
                    res = await (asyncio.wait_for(coro, timeout=timeout) if timeout is not None else coro)
                    stdout_bytes = res.stdout or b""
                    stderr_bytes = res.stderr or b""
                    exit_code = res.exit_status
                except asyncio.TimeoutError:
                    timed_out = True

            duration_ms = int((time.monotonic() - start) * 1000)
            return {
                "exit_code": exit_code,
                "signal": term_signal,
                "stdout": stdout_bytes.decode("utf-8", errors="replace"),
                "stderr": stderr_bytes.decode("utf-8", errors="replace"),
                "timed_out": timed_out,
                "duration_ms": duration_ms,
            }

        return self.run_sync(_exec(), timeout=(timeout + 10.0) if timeout is not None else None)


class AsyncSshSession:
    """Interactive SSH session backed by an asyncssh remote PTY channel (works on Windows)."""

    def __init__(
        self,
        *,
        pool: AsyncSshPool,
        connection: Any,
        session_id: str,
        session_name: str | None,
        target: str,
        argv: list[str],
        remote_command: str | None,
        transcript_path: Path,
        observer_mode: str,
        auto_close: bool,
        utcnow_fn: Callable[[], datetime],
        format_ts_fn: Callable[[datetime | None], str | None],
        unread_cap: int = 1_048_576,
    ) -> None:
        self._pool = pool
        self._connection = connection
        self.session_id = session_id
        self.session_name = session_name
        self.target = target
        self.argv = list(argv)
        self.remote_command = remote_command
        self.auto_close = auto_close
        self._utcnow = utcnow_fn
        self._format_ts = format_ts_fn
        self._unread_cap = unread_cap

        self.started_at = self._utcnow()
        self.last_activity_at = self.started_at
        self.ended_at: datetime | None = None
        self.exit_code: int | None = None
        self.exit_signal: int | None = None
        self.exit_reason: str | None = None

        self._lock = threading.Condition()
        self._unread_chunks: deque[str] = deque()
        self._unread_chars = 0
        self._dropped_chars = 0

        self._transcript_path = transcript_path
        self._transcript_path.parent.mkdir(parents=True, exist_ok=True)
        self._transcript_file = open(self._transcript_path, "a", encoding="utf-8")
        self._transcript_lock = threading.Lock()

        self._process: asyncssh.SSHClientProcess[bytes] | None = None
        self._observer_mode = "transcript"
        self._observer_warning = (
            "tmux observer is unavailable on Windows; using transcript observer."
            if observer_mode == "tmux"
            else None
        )

        # Start remote PTY channel synchronously before returning
        self._pool.run_sync(self._start_remote_pty(), timeout=30.0)
        self._pool.submit(self._reader_loop())

    async def _start_remote_pty(self) -> None:
        conn = await self._pool.get_connection(self._connection)
        self._process = await conn.create_process(
            self.remote_command,
            term_type="xterm-256color",
            term_size=(120, 40),
            encoding=None,
        )

    def ensure_observer_mode(self, observer_mode: str) -> None:
        return None

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self.ended_at is None

    def _append_output(self, text: str) -> None:
        if not text:
            return
        with self._transcript_lock:
            if not self._transcript_file.closed:
                self._transcript_file.write(text)
                self._transcript_file.flush()
        with self._lock:
            self.last_activity_at = self._utcnow()
            self._unread_chunks.append(text)
            self._unread_chars += len(text)
            while self._unread_chars > self._unread_cap and self._unread_chunks:
                removed = self._unread_chunks.popleft()
                self._unread_chars -= len(removed)
                self._dropped_chars += len(removed)
            self._lock.notify_all()

    async def _reader_loop(self) -> None:
        assert self._process is not None
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        try:
            while True:
                data = await self._process.stdout.read(4096)
                if not data:
                    break
                self._append_output(decoder.decode(data))
            tail = decoder.decode(b"", final=True)
            if tail:
                self._append_output(tail)
            await self._process.wait()
        except Exception as exc:
            self._append_output(f"\n[session error: {exc}]\n")
        finally:
            exit_status = self._process.exit_status if self._process else None
            with self._lock:
                self.ended_at = self._utcnow()
                self.exit_code = exit_status
                if self.exit_reason is None:
                    self.exit_reason = "exited" if exit_status == 0 else "failed"
                self._lock.notify_all()
            with self._transcript_lock:
                if not self._transcript_file.closed:
                    self._transcript_file.close()

    def _pop_output_locked(self, max_output_chars: int) -> tuple[str, bool]:
        if not self._unread_chunks:
            return "", False
        collected: list[str] = []
        remaining = max_output_chars
        while self._unread_chunks and remaining > 0:
            chunk = self._unread_chunks[0]
            if len(chunk) <= remaining:
                collected.append(self._unread_chunks.popleft())
                self._unread_chars -= len(chunk)
                remaining -= len(chunk)
            else:
                collected.append(chunk[:remaining])
                self._unread_chunks[0] = chunk[remaining:]
                self._unread_chars -= remaining
                remaining = 0
        return "".join(collected), self._unread_chars > 0

    def _snapshot_locked(self, *, output: str, truncated: bool) -> dict[str, Any]:
        now = self._utcnow()
        end_ref = self.ended_at or now
        uptime = max(0.0, (end_ref - self.started_at).total_seconds())
        idle = max(0.0, (now - self.last_activity_at).total_seconds())
        try:
            transcript_size = self._transcript_path.stat().st_size
        except OSError:
            transcript_size = 0
        observer: dict[str, Any] = {
            "mode": self._observer_mode,
            "transcript_path": str(self._transcript_path),
            "observer_command": f"Get-Content -Wait -Path '{self._transcript_path}'",
        }
        if self._observer_warning:
            observer["warning"] = self._observer_warning
        return {
            "ok": True,
            "session_id": self.session_id,
            "session_name": self.session_name,
            "target": self.target,
            "state": "running" if self.ended_at is None else "exited",
            "auto_close": self.auto_close,
            "started_at": self._format_ts(self.started_at),
            "ended_at": self._format_ts(self.ended_at),
            "uptime_seconds": round(uptime, 3),
            "idle_seconds": round(idle, 3),
            "exit_code": self.exit_code,
            "signal": self.exit_signal,
            "exit_reason": self.exit_reason,
            "output": output,
            "truncated": truncated,
            "pending_output_chars": self._unread_chars,
            "dropped_output_chars": self._dropped_chars,
            "transcript_size_bytes": transcript_size,
            "observer": observer,
        }

    def read(self, *, wait_seconds: float, max_output_chars: int) -> dict[str, Any]:
        deadline = time.monotonic() + wait_seconds
        with self._lock:
            while self._unread_chars == 0 and self.ended_at is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._lock.wait(timeout=remaining)
            output, truncated = self._pop_output_locked(max_output_chars)
            return self._snapshot_locked(output=output, truncated=truncated)

    def write(self, *, input_text: str, wait_seconds: float, max_output_chars: int) -> dict[str, Any]:
        with self._lock:
            if self.ended_at is not None or self._process is None:
                raise RuntimeError(f"Session '{self.session_id}' has already exited.")

        async def _send() -> None:
            assert self._process is not None
            self._process.stdin.write(input_text.encode("utf-8"))
            await self._process.stdin.drain()

        self._pool.run_sync(_send(), timeout=10.0)
        with self._lock:
            self.last_activity_at = self._utcnow()
        return self.read(wait_seconds=wait_seconds, max_output_chars=max_output_chars)

    def stop(self, *, force: bool, wait_seconds: float, max_output_chars: int) -> dict[str, Any]:
        async def _close() -> None:
            if self._process is None:
                return
            try:
                if force:
                    self._process.kill()
                else:
                    self._process.terminate()
            except Exception:
                pass
            try:
                self._process.close()
            except Exception:
                pass

        with self._lock:
            if self.ended_at is None and self.exit_reason is None:
                self.exit_reason = "killed" if force else "terminated"
        self._pool.run_sync(_close(), timeout=5.0)
        return self.read(wait_seconds=wait_seconds, max_output_chars=max_output_chars)

    def summary(self) -> dict[str, Any]:
        with self._lock:
            snap = self._snapshot_locked(output="", truncated=False)
            snap.pop("output", None)
            snap.pop("truncated", None)
            return snap
