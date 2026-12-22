"""A real PTY running the user's own shell, for the terminal panel.

The panel is off unless ``[app] terminal = true``. The audit log records
session open and close; keystrokes and output are never recorded.
"""
from __future__ import annotations

import fcntl
import os
import pwd
import shutil
import signal
import struct
import subprocess
import termios
import time

READ_CHUNK = 65536
SETSID = shutil.which("setsid") or "/usr/bin/setsid"


class PtySession:
    def __init__(self, cols: int = 110, rows: int = 30):
        user = pwd.getpwuid(os.getuid())
        self.shell = os.environ.get("SHELL") or user.pw_shell or "/bin/bash"
        env = dict(os.environ)
        env.update({"TERM": "xterm-256color", "COLORTERM": "truecolor",
                    "HOME": user.pw_dir, "USER": user.pw_name, "LOGNAME": user.pw_name,
                    "SHELL": self.shell, "TERM_PROGRAM": "aerie", "TERM_PROGRAM_VERSION": "2"})
        master, slave = os.openpty()
        # Spawned via subprocess (fork+exec in C, safe with Qt's threads);
        # util-linux `setsid -c` makes the PTY the controlling tty.
        cwd = user.pw_dir if os.path.isdir(user.pw_dir) else "/"
        try:
            self.proc = subprocess.Popen(
                [SETSID, "-c", self.shell], stdin=slave, stdout=slave, stderr=slave,
                cwd=cwd, env=env, close_fds=True)
        except OSError:
            os.close(master)
            raise
        finally:
            os.close(slave)
        self.pid, self.fd = self.proc.pid, master
        os.set_blocking(master, False)
        self.resize(cols, rows)
        self.started = time.time()

    def resize(self, cols: int, rows: int) -> None:
        cols = max(2, min(int(cols), 1000))
        rows = max(2, min(int(rows), 500))
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

    def title(self) -> str | None:
        """Konsole's default tab title: "<dir> : <program>" of the
        foreground process (home shown as ~)."""
        try:
            pg = os.tcgetpgrp(self.fd)
            with open(f"/proc/{pg}/comm") as f:
                prog = f.read().strip()
            cwd = os.readlink(f"/proc/{pg}/cwd")
        except OSError:
            return None
        home = os.path.expanduser("~")
        if cwd == home:
            d = "~"
        elif cwd == "/":
            d = "/"
        else:
            d = os.path.basename(cwd.rstrip("/"))
        return f"{d} : {prog}"

    def write(self, data: bytes) -> None:
        view = memoryview(data)
        while view:
            try:
                n = os.write(self.fd, view)
            except BlockingIOError:
                time.sleep(0.005)
                continue
            view = view[n:]

    def close(self) -> None:
        try:
            os.killpg(self.pid, signal.SIGHUP)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            os.close(self.fd)
        except OSError:
            pass
        try:
            self.proc.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(self.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                pass
            self.proc.wait()
