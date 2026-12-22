"""Poll-based log followers with persisted offsets and rotation handling."""
from __future__ import annotations

import json
import os
import queue
import subprocess
import threading


class FileTail:
    """Follows one file. Resumes from the stored offset; on rotation (inode
    change) or truncation it drains the old handle then reopens."""

    MAX_LINES = 5000     # per poll, keeps a backlog from starving other sources

    def __init__(self, name: str, path: str, store, start_at_end: bool = True):
        self.name, self.path, self.store = name, path, store
        self.start_at_end = start_at_end
        self.f = None
        self.inode = None
        self.buf = b""
        self.error: str | None = None

    def _open(self) -> bool:
        try:
            f = open(self.path, "rb")
        except FileNotFoundError:
            self.error = "missing"
            return False
        except PermissionError:
            self.error = "permission denied"
            return False
        st = os.fstat(f.fileno())
        inode, off, _ = self.store.get_cursor(self.name)
        if inode == st.st_ino and off <= st.st_size:
            f.seek(off)
        elif inode is None and self.start_at_end:
            f.seek(0, os.SEEK_END)
        # else: new file after rotation -> read from start
        self.f, self.inode, self.buf, self.error = f, st.st_ino, b"", None
        return True

    def poll(self) -> list[str]:
        if self.f is None and not self._open():
            return []
        lines = self._read()
        try:
            st = os.stat(self.path)
            rotated = st.st_ino != self.inode
            truncated = not rotated and st.st_size < self.f.tell()
        except FileNotFoundError:
            rotated, truncated = True, False
        if rotated or truncated:
            lines += self._read()            # drain whatever is left
            self.f.close()
            self.f = None
            if truncated:
                self.store.set_cursor(self.name, self.inode, 0)
            else:
                self.store.set_cursor(self.name, None, 0)
                self.start_at_end = False    # read the new file from its start
        else:
            self.store.set_cursor(self.name, self.inode, self.f.tell() - len(self.buf))
        return lines

    def _read(self) -> list[str]:
        out = []
        for _ in range(self.MAX_LINES):
            chunk = self.f.readline()
            if not chunk:
                break
            if not chunk.endswith(b"\n"):
                self.buf += chunk          # partial line: wait for the rest
                break
            out.append((self.buf + chunk).decode("utf-8", "replace"))
            self.buf = b""
        return out


class JournalTail:
    """Follows journald via ``journalctl -f -o json``. Lines are queued by a
    reader thread; the journal cursor is persisted so restarts resume."""

    def __init__(self, name: str, store, matches: list[str], extra_args: list[str] | None = None):
        self.name, self.store = name, store
        self.matches = matches
        self.extra = extra_args or []
        self.q: queue.Queue[str] = queue.Queue(maxsize=50000)
        self.proc: subprocess.Popen | None = None
        self.error: str | None = None
        self._last_cursor: str | None = None

    @staticmethod
    def has_access() -> bool:
        """System journal is readable by root and members of adm/systemd-journal."""
        if os.geteuid() == 0:
            return True
        import grp
        allowed = set()
        for g in ("adm", "systemd-journal"):
            try:
                allowed.add(grp.getgrnam(g).gr_gid)
            except KeyError:
                pass
        return bool(allowed & (set(os.getgroups()) | {os.getegid()}))

    def start(self) -> None:
        if not self.has_access():
            self.error = "no journal access (needs adm or systemd-journal group)"
        _, _, cursor = self.store.get_cursor(self.name)
        args = ["journalctl", "-f", "-o", "json", "--no-pager", *self.extra]
        args += ["--after-cursor", cursor] if cursor else ["-n", "0"]
        args += self.matches
        try:
            self.proc = subprocess.Popen(args, stdout=subprocess.PIPE,
                                         stderr=subprocess.PIPE, text=True, bufsize=1)
        except FileNotFoundError:
            self.error = "journalctl missing"
            return
        threading.Thread(target=self._reader, daemon=True, name=f"journal-{self.name}").start()
        threading.Thread(target=self._stderr, daemon=True).start()

    def _reader(self) -> None:
        for line in self.proc.stdout:
            try:
                self.q.put(line, timeout=5)
            except queue.Full:
                pass

    def _stderr(self) -> None:
        for _ in self.proc.stderr:
            pass

    def poll(self) -> list[str]:
        out = []
        while len(out) < 5000:
            try:
                out.append(self.q.get_nowait())
            except queue.Empty:
                break
        if out:
            try:
                c = json.loads(out[-1]).get("__CURSOR")
            except json.JSONDecodeError:
                c = None
            if c and c != self._last_cursor:
                self.store.set_cursor(self.name, None, 0, c)
                self._last_cursor = c
        if self.proc and self.proc.poll() is not None and not self.error:
            self.error = f"journalctl exited {self.proc.returncode}"
        return out

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
