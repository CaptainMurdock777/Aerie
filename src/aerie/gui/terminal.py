"""Terminal panel: a real shell on a PTY, drawn natively in Qt.

pyte keeps the screen state; this widget draws it with Konsole's profile
(font, cursor, scrollback, selection behaviour, shortcuts) and Aerie's
colours. Wayland does not allow embedding Konsole's own window, so this is
Aerie's own terminal that follows Konsole's look and keys.
"""
from __future__ import annotations

import copy
import os
import re
import time
from collections import deque
from collections import defaultdict

import pyte
from pyte.screens import Margins, StaticDefaultDict
from PyQt6.QtCore import QEvent, QPointF, QRectF, QSocketNotifier, Qt, QTimer, QUrl, pyqtSignal
from PyQt6.QtGui import (QClipboard, QColor, QDesktopServices, QFont, QFontMetricsF, QGuiApplication,
                         QKeySequence, QPainter, QPen)
from PyQt6.QtWidgets import (QHBoxLayout, QLabel, QLineEdit, QMenu, QScrollBar, QTabWidget,
                             QToolButton, QVBoxLayout, QWidget)

from . import theme
from .konsole import THEME
from .pty import READ_CHUNK, PtySession

APP_CURSOR = 1 << 5            # DECCKM (private mode 1), pyte shifts private modes by 5
BRACKETED_PASTE = 2004 << 5
ALT_SCREENS = (47, 1047, 1049)
WORD_CHARS = set(":@-./_~?&=%+#")
URL_RE = re.compile(r"(?:https?|ftp|file)://[^\s<>\"'`]+|www\.[^\s<>\"'`]+")

_NAMED = {"black": "black", "red": "red", "green": "green", "brown": "yellow",
          "yellow": "yellow", "blue": "blue", "magenta": "magenta", "cyan": "cyan",
          "white": "white"}


def _palette() -> dict[str, QColor]:
    return {k: QColor(v) for k, v in THEME.items() if v.startswith("#")}


class TermScreen(pyte.Screen):
    """pyte screen with scrollback, the alternate screen, and replies to the
    shell's status queries written back to the PTY."""

    def __init__(self, columns: int, lines: int, scrollback: int, writer):
        self.history: deque = deque(maxlen=max(0, scrollback) or None)
        self.scrollback_max = max(0, scrollback)
        self.pushed = 0                 # lines ever pushed into history
        self.alt = None                 # (main buffer, saved cursor) while on the alt screen
        self._writer = writer
        super().__init__(columns, lines)

    def write_process_input(self, data: str) -> None:
        self._writer(data.encode())

    def _new_buffer(self):
        return defaultdict(lambda: StaticDefaultDict(self.default_char))

    def index(self):
        top, bottom = self.margins or Margins(0, self.lines - 1)
        if (self.cursor.y == bottom and top == 0 and self.alt is None
                and self.scrollback_max):
            self.history.append(dict(self.buffer[0]))
            self.pushed += 1
        super().index()

    def reset(self):
        super().reset()
        self.alt = None

    def clear_history(self) -> None:
        self.history.clear()

    def set_mode(self, *modes, **kwargs):
        if kwargs.get("private"):
            for m in [m for m in modes if m in ALT_SCREENS]:
                if self.alt is None:
                    self.alt = (self.buffer, copy.copy(self.cursor))
                    self.buffer = self._new_buffer()
                    self.dirty.update(range(self.lines))
            modes = tuple(m for m in modes if m not in ALT_SCREENS)
            if not modes:
                return
        super().set_mode(*modes, **kwargs)

    def reset_mode(self, *modes, **kwargs):
        if kwargs.get("private"):
            for m in [m for m in modes if m in ALT_SCREENS]:
                if self.alt is not None:
                    self.buffer, cur = self.alt
                    self.alt = None
                    if m == 1049:
                        self.cursor = cur
                    self.dirty.update(range(self.lines))
            modes = tuple(m for m in modes if m not in ALT_SCREENS)
            if not modes:
                return
        super().reset_mode(*modes, **kwargs)

    def resize(self, lines=None, columns=None):
        lines = lines or self.lines
        columns = columns or self.columns
        if lines < self.lines:
            # Keep the cursor's line on screen: lines that fall off the top
            # go to scrollback (pyte's own resize would drop them).
            excess = max(0, self.cursor.y + 1 - lines)
            if excess:
                if self.alt is None and self.scrollback_max:
                    for y in range(excess):
                        self.history.append(dict(self.buffer[y]))
                        self.pushed += 1
                nb = self._new_buffer()
                for y in range(excess, self.lines):
                    if y in self.buffer:
                        nb[y - excess] = self.buffer[y]
                self.buffer = nb
                self.cursor.y -= excess
            for y in [y for y in self.buffer if y >= lines]:
                del self.buffer[y]
            self.lines = lines
        super().resize(lines, columns)
        self.set_margins()
        self.dirty.update(range(self.lines))


class TerminalView(QWidget):
    """One shell session."""
    titleChanged = pyqtSignal(str)
    finished = pyqtSignal()
    request = pyqtSignal(str)          # new_tab, close_tab, next_tab, prev_tab, move_left, ...

    def __init__(self, profile: dict, parent=None):
        super().__init__(parent)
        self.profile = profile
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setAttribute(Qt.WidgetAttribute.WA_OpaquePaintEvent)
        self.setAttribute(Qt.WidgetAttribute.WA_InputMethodEnabled)
        self.setMouseTracking(True)
        self.setCursor(Qt.CursorShape.IBeamCursor)
        self.colors = _palette()
        self.base_pt = float(profile["font_pt"])
        self.zoom = 0.0
        self._set_font()

        self.session = PtySession(80, 24)
        self.screen = TermScreen(80, 24, int(profile["scrollback"]), self.session.write)
        self.stream = pyte.ByteStream(self.screen)
        self.offset = 0                 # lines scrolled back from the live bottom
        self.sel: tuple | None = None   # ((g, col), (g, col)) global line ids
        self._sel_anchor = None
        self._clicks = 0
        self._last_click = 0
        self.hover_link = None          # (g, c0, c1, url)
        self.title = "~ : bash"
        self._alive = True

        self.bar = QScrollBar(Qt.Orientation.Vertical, self)
        self.bar.valueChanged.connect(self._bar_moved)
        self._bar_sync = False

        self.notifier = QSocketNotifier(self.session.fd, QSocketNotifier.Type.Read, self)
        self.notifier.activated.connect(self._readable)
        self._paint_pending = False

        self.blink_on = True
        self.blink = QTimer(self, interval=600)
        self.blink.timeout.connect(self._blink)
        if profile.get("cursor_blink"):
            self.blink.start()
        self.titles = QTimer(self, interval=1000)
        self.titles.timeout.connect(self._poll_title)
        self.titles.start()

    # -- font / geometry --------------------------------------------------
    def _set_font(self):
        pt = max(5.0, self.base_pt + self.zoom)
        self.font_n = theme.mono(pt)
        self.font_n.setStyleStrategy(QFont.StyleStrategy.PreferAntialias)
        self.font_b = QFont(self.font_n)
        self.font_b.setBold(True)
        self.font_i = QFont(self.font_n)
        self.font_i.setItalic(True)
        self.font_bi = QFont(self.font_b)
        self.font_bi.setItalic(True)
        fm = QFontMetricsF(self.font_n)
        self.cw = fm.horizontalAdvance("M")
        self.ch = round(fm.height())
        self.ascent = fm.ascent()

    def _grid(self) -> tuple[int, int]:
        w = max(1, self.width() - self.bar.sizeHint().width() - 6)
        cols = max(10, int(w // self.cw))
        rows = max(3, int((self.height() - 4) // self.ch))
        return cols, rows

    def resizeEvent(self, e):
        bw = self.bar.sizeHint().width()
        self.bar.setGeometry(self.width() - bw, 0, bw, self.height())
        cols, rows = self._grid()
        if (cols, rows) != (self.screen.columns, self.screen.lines):
            self.screen.resize(rows, cols)
            if self._alive:
                try:
                    self.session.resize(cols, rows)
                except OSError:
                    pass
            self.offset = min(self.offset, len(self.screen.history))
        self._sync_bar()
        super().resizeEvent(e)

    def set_zoom(self, delta: float | None):
        self.zoom = 0.0 if delta is None else max(-6.0, min(24.0, self.zoom + delta))
        self._set_font()
        self._relayout()

    def _relayout(self):
        cols, rows = self._grid()
        self.screen.resize(rows, cols)
        if self._alive:
            try:
                self.session.resize(cols, rows)
            except OSError:
                pass
        self._sync_bar()
        self.update()

    # -- pty io -----------------------------------------------------------
    def _readable(self):
        try:
            data = os.read(self.session.fd, READ_CHUNK)
        except BlockingIOError:
            return
        except OSError:
            data = b""
        if not data:
            self._end()
            return
        before = self.screen.pushed
        self.stream.feed(data)
        grown = self.screen.pushed - before
        if self.offset and grown:       # keep the scrolled-back view on the same text
            self.offset = min(self.offset + grown, len(self.screen.history))
        if not self._paint_pending:
            self._paint_pending = True
            QTimer.singleShot(12, self._flush)

    def _flush(self):
        self._paint_pending = False
        self._sync_bar()
        self.update()

    def _end(self):
        if not self._alive:
            return
        self._alive = False
        self.notifier.setEnabled(False)
        self.titles.stop()
        self.finished.emit()

    def send(self, data: bytes | str):
        if not self._alive:
            return
        if isinstance(data, str):
            data = data.encode()
        try:
            self.session.write(data)
        except OSError:
            self._end()

    def close_session(self):
        self.notifier.setEnabled(False)
        self.titles.stop()
        self.blink.stop()
        self._alive = False
        self.session.close()

    def _poll_title(self):
        t = self.session.title()
        if t and t != self.title:
            self.title = t
            self.titleChanged.emit(t)

    def _blink(self):
        self.blink_on = not self.blink_on
        self.update(self._cursor_rect().toAlignedRect().adjusted(-2, -2, 2, 2))

    # -- scrollback -------------------------------------------------------
    def _sync_bar(self):
        n = len(self.screen.history)
        self._bar_sync = True
        self.bar.setRange(0, n)
        self.bar.setPageStep(self.screen.lines)
        self.bar.setValue(n - self.offset)
        self._bar_sync = False

    def _bar_moved(self, v):
        if self._bar_sync:
            return
        self.offset = len(self.screen.history) - v
        self.update()

    def scroll_lines(self, n: int):
        self.offset = max(0, min(len(self.screen.history), self.offset + n))
        self._sync_bar()
        self.update()

    def clear_scrollback(self, reset: bool = False):
        self.screen.clear_history()
        self.offset = 0
        self.sel = None
        if reset:
            self.screen.reset()
            self.send(b"\x0c")
        self._sync_bar()
        self.update()

    # global line id g: history lines then screen rows (stable while scrolling)
    def _first_g(self) -> int:
        return self.screen.pushed - len(self.screen.history)

    def _line(self, g: int):
        s = self.screen
        if g >= s.pushed:
            y = g - s.pushed
            return s.buffer[y] if 0 <= y < s.lines else None
        i = g - self._first_g()
        return s.history[i] if 0 <= i < len(s.history) else None

    def _row_g(self, row: int) -> int:
        return self.screen.pushed - self.offset + row

    def _line_text(self, g: int, c0: int = 0, c1: int | None = None) -> str:
        line = self._line(g)
        if line is None:
            return ""
        d = self.screen.default_char
        c1 = self.screen.columns if c1 is None else c1
        return "".join(line.get(x, d).data for x in range(c0, c1))

    # -- painting ---------------------------------------------------------
    def _color(self, name: str, fg: bool, bold: bool) -> QColor:
        if name == "default":
            return self.colors["foreground" if fg else "background"]
        key = _NAMED.get(name)
        if key:
            if fg and bold:
                key = "bright" + key[0].upper() + key[1:]
            return self.colors[key]
        if len(name) == 6:
            return QColor("#" + name)
        return self.colors["foreground" if fg else "background"]

    def _cursor_rect(self) -> QRectF:
        c = self.screen.cursor
        x, y = 3 + c.x * self.cw, 2 + (c.y + self.offset) * self.ch
        return QRectF(x, y, self.cw, self.ch)

    def paintEvent(self, e):
        p = QPainter(self)
        bg = self.colors["background"]
        p.fillRect(self.rect(), bg)
        s = self.screen
        d = s.default_char
        sel = self._sel_norm()
        selbg = QColor(THEME["selectionBackground"][:7])
        selbg.setAlpha(int(THEME["selectionBackground"][7:9], 16) if len(THEME["selectionBackground"]) > 7 else 90)
        top_row = max(0, int((e.rect().top() - 2) // self.ch))
        bot_row = min(s.lines - 1, int((e.rect().bottom() - 2) // self.ch))
        for row in range(top_row, bot_row + 1):
            g = self._row_g(row)
            line = self._line(g)
            if line is None:
                continue
            y = 2 + row * self.ch
            x = 0
            while x < s.columns:
                c = line.get(x, d)
                key = (c.fg, c.bg, c.bold, c.italics, c.underscore, c.strikethrough, c.reverse)
                start = x
                chars = [c.data]
                x += 1
                while x < s.columns:
                    n = line.get(x, d)
                    if (n.fg, n.bg, n.bold, n.italics, n.underscore, n.strikethrough, n.reverse) != key:
                        break
                    chars.append(n.data)
                    x += 1
                self._draw_run(p, start, y, "".join(chars), c, x - start)
            if sel and sel[0][0] <= g <= sel[1][0]:
                c0 = sel[0][1] if g == sel[0][0] else 0
                c1 = sel[1][1] if g == sel[1][0] else s.columns
                if c1 > c0:
                    p.fillRect(QRectF(3 + c0 * self.cw, y, (c1 - c0) * self.cw, self.ch), selbg)
            if self.hover_link and self.hover_link[0] == g:
                _, c0, c1, _ = self.hover_link
                p.setPen(QPen(self.colors["cyan"], 1))
                yy = y + self.ch - 1.5
                p.drawLine(QPointF(3 + c0 * self.cw, yy), QPointF(3 + c1 * self.cw, yy))
        self._draw_cursor(p)
        p.end()

    def _draw_run(self, p: QPainter, col: int, y: float, text: str, c, ncells: int):
        fg = self._color(c.fg, True, c.bold)
        bgc = self._color(c.bg, False, False) if c.bg != "default" else None
        if c.reverse:
            fg, bgc = (bgc or self.colors["background"]), fg
        x = 3 + col * self.cw
        if bgc is not None:
            p.fillRect(QRectF(x, y, ncells * self.cw, self.ch), bgc)
        if not text.strip():
            return
        p.setFont(self.font_bi if (c.bold and c.italics) else self.font_b if c.bold
                  else self.font_i if c.italics else self.font_n)
        p.setPen(fg)
        # draw per cell so fallback glyphs never drift the grid
        base = y + self.ascent + (self.ch - QFontMetricsF(self.font_n).height()) / 2
        if text.isascii():
            p.drawText(QPointF(x, base), text)
        else:
            cx = x
            for ch in text:
                if ch:
                    p.drawText(QPointF(cx, base), ch)
                cx += self.cw
        if c.underscore:
            p.drawLine(QPointF(x, y + self.ch - 1.5), QPointF(x + ncells * self.cw, y + self.ch - 1.5))
        if c.strikethrough:
            p.drawLine(QPointF(x, y + self.ch / 2), QPointF(x + ncells * self.cw, y + self.ch / 2))

    def _draw_cursor(self, p: QPainter):
        s = self.screen
        if s.cursor.hidden or not self._alive:
            return
        row = s.cursor.y + self.offset
        if row >= s.lines:
            return
        r = self._cursor_rect()
        cur = self.colors["cursor"]
        focused = self.hasFocus()
        if not focused:
            p.setPen(QPen(cur, 1))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawRect(r.adjusted(0.5, 0.5, -0.5, -0.5))
            return
        if self.profile.get("cursor_blink") and not self.blink_on:
            return
        shape = self.profile.get("cursor", "block")
        if shape == "bar":
            p.fillRect(QRectF(r.x(), r.y(), 2, r.height()), cur)
        elif shape == "underline":
            p.fillRect(QRectF(r.x(), r.bottom() - 2, r.width(), 2), cur)
        else:
            p.fillRect(r, cur)
            ch = s.buffer[s.cursor.y].get(s.cursor.x, s.default_char)
            if ch.data.strip():
                p.setFont(self.font_b if ch.bold else self.font_n)
                p.setPen(self.colors["background"])
                p.drawText(QPointF(r.x(), r.y() + self.ascent), ch.data)

    # -- selection --------------------------------------------------------
    def _cell(self, pos) -> tuple[int, int]:
        col = int(max(0, min(self.screen.columns, (pos.x() - 3) / self.cw + 0.5)))
        row = int(max(0, min(self.screen.lines - 1, (pos.y() - 2) // self.ch)))
        return self._row_g(row), col

    def _sel_norm(self):
        if not self.sel:
            return None
        a, b = self.sel
        return (a, b) if a <= b else (b, a)

    def selected_text(self) -> str:
        s = self._sel_norm()
        if not s:
            return ""
        (g0, c0), (g1, c1) = s
        out = []
        for g in range(g0, g1 + 1):
            t = self._line_text(g, c0 if g == g0 else 0, c1 if g == g1 else None)
            if self.profile.get("trim_trailing", True) or g != g1:
                t = t.rstrip()
            out.append(t)
        return "\n".join(out)

    def _word_at(self, g: int, col: int) -> tuple[int, int]:
        t = self._line_text(g)
        ok = lambda ch: ch.isalnum() or ch in WORD_CHARS
        if col >= len(t) or not ok(t[col]):
            return col, min(col + 1, len(t))
        a = col
        while a > 0 and ok(t[a - 1]):
            a -= 1
        b = col
        while b < len(t) and ok(t[b]):
            b += 1
        return a, b

    def _copy_selection(self, clipboard: bool):
        t = self.selected_text()
        if not t:
            return
        cb = QGuiApplication.clipboard()
        if cb.supportsSelection():
            cb.setText(t, QClipboard.Mode.Selection)
        if clipboard:
            cb.setText(t, QClipboard.Mode.Clipboard)

    def select_all(self):
        self.sel = ((self._first_g(), 0), (self.screen.pushed + self.screen.lines - 1,
                                           self.screen.columns))
        self._copy_selection(self.profile.get("copy_on_select", False))
        self.update()

    def _link_at(self, g: int, col: int):
        t = self._line_text(g)
        for m in URL_RE.finditer(t):
            if m.start() <= col < m.end():
                url = m.group(0).rstrip(".,;:)]}'\"")
                return g, m.start(), m.start() + len(url), url
        return None

    def mousePressEvent(self, e):
        self.setFocus()
        g, col = self._cell(e.position())
        if e.button() == Qt.MouseButton.LeftButton:
            if (e.modifiers() & Qt.KeyboardModifier.ControlModifier) and self.profile.get("links", True):
                link = self._link_at(g, col)
                if link:
                    url = link[3] if "://" in link[3] else "https://" + link[3]
                    QDesktopServices.openUrl(QUrl(url))
                    return
            now = e.timestamp()
            self._clicks = self._clicks + 1 if now - self._last_click < 400 else 1
            self._last_click = now
            if self._clicks == 2:
                a, b = self._word_at(g, col)
                self.sel = ((g, a), (g, b))
                self._sel_anchor = None
            elif self._clicks >= 3:
                self.sel = ((g, 0), (g, self.screen.columns))
                self._sel_anchor = None
            else:
                self.sel = None
                self._sel_anchor = (g, col)
            self.update()
        elif e.button() == Qt.MouseButton.MiddleButton:
            self.paste(selection=True)

    def mouseMoveEvent(self, e):
        g, col = self._cell(e.position())
        if e.buttons() & Qt.MouseButton.LeftButton and self._sel_anchor:
            self.sel = (self._sel_anchor, (g, col))
            y = e.position().y()
            if y < 0:
                self.scroll_lines(1)
            elif y > self.height():
                self.scroll_lines(-1)
            self.update()
            return
        if self.profile.get("links", True):
            link = self._link_at(g, col)
            if link != self.hover_link:
                self.hover_link = link
                self.setCursor(Qt.CursorShape.PointingHandCursor if link else Qt.CursorShape.IBeamCursor)
                self.setToolTip("Ctrl+click to open" if link else "")
                self.update()

    def mouseReleaseEvent(self, e):
        if e.button() == Qt.MouseButton.LeftButton:
            s = self._sel_norm()
            if s and s[0] == s[1]:
                self.sel = None
            if self.sel:
                self._copy_selection(self.profile.get("copy_on_select", False))
            self._sel_anchor = None
            self.update()

    def mouseDoubleClickEvent(self, e):
        self.mousePressEvent(e)

    def wheelEvent(self, e):
        steps = e.angleDelta().y() / 40     # ~3 lines per notch
        if not steps:
            return
        if self.screen.alt is not None:      # less, vim, htop: send arrows like Konsole
            key = b"\x1bOA" if steps > 0 else b"\x1bOB"
            if not (APP_CURSOR in self.screen.mode):
                key = key.replace(b"O", b"[")
            self.send(key * int(abs(steps)))
            return
        self.scroll_lines(int(steps))

    def contextMenuEvent(self, e):
        m = QMenu(self)
        a = m.addAction("Copy", lambda: self._copy_selection(True))
        a.setShortcut(QKeySequence("Ctrl+Shift+C"))
        a.setEnabled(bool(self.sel))
        m.addAction("Paste", self.paste).setShortcut(QKeySequence("Ctrl+Shift+V"))
        m.addAction("Select All", self.select_all).setShortcut(QKeySequence("Ctrl+Shift+A"))
        link = self.hover_link
        if link:
            m.addAction("Copy Link Address",
                        lambda: QGuiApplication.clipboard().setText(link[3]))
        m.addSeparator()
        m.addAction("Find…", lambda: self.request.emit("find")).setShortcut(QKeySequence("Ctrl+Shift+F"))
        m.addAction("Clear Scrollback", self.clear_scrollback)
        m.addAction("Clear Scrollback and Reset", lambda: self.clear_scrollback(True)).setShortcut(
            QKeySequence("Ctrl+Shift+K"))
        m.addSeparator()
        m.addAction("New Tab", lambda: self.request.emit("new_tab")).setShortcut(QKeySequence("Ctrl+Shift+T"))
        m.addAction("Close Tab", lambda: self.request.emit("close_tab")).setShortcut(QKeySequence("Ctrl+Shift+W"))
        m.exec(e.globalPos())

    def paste(self, selection: bool = False):
        cb = QGuiApplication.clipboard()
        t = ""
        if selection and cb.supportsSelection():
            t = cb.text(QClipboard.Mode.Selection)
        t = t or cb.text(QClipboard.Mode.Clipboard)
        if not t:
            return
        t = t.replace("\r\n", "\r").replace("\n", "\r")
        if BRACKETED_PASTE in self.screen.mode:
            t = "\x1b[200~" + t.replace("\x1b[201~", "") + "\x1b[201~"
        self._to_bottom()
        self.send(t)

    def _to_bottom(self):
        if self.offset:
            self.offset = 0
            self._sync_bar()
        self.update()

    # -- keyboard ---------------------------------------------------------
    def event(self, e):
        if e.type() == QEvent.Type.ShortcutOverride:
            e.accept()                   # the terminal gets every key while focused
            return True
        if e.type() == QEvent.Type.KeyPress and e.key() in (Qt.Key.Key_Tab, Qt.Key.Key_Backtab):
            self.keyPressEvent(e)
            return True
        return super().event(e)

    def focusInEvent(self, e):
        self.blink_on = True
        self.update()
        super().focusInEvent(e)

    def focusOutEvent(self, e):
        self.update()
        super().focusOutEvent(e)

    def _konsole_shortcut(self, e) -> bool:
        K, M = Qt.Key, Qt.KeyboardModifier
        mods = e.modifiers() & (M.ShiftModifier | M.ControlModifier | M.AltModifier | M.MetaModifier)
        k = e.key()
        cs = M.ControlModifier | M.ShiftModifier
        if mods == cs:
            act = {K.Key_C: lambda: self._copy_selection(True), K.Key_V: self.paste,
                   K.Key_A: self.select_all,
                   K.Key_T: lambda: self.request.emit("new_tab"),
                   K.Key_W: lambda: self.request.emit("close_tab"),
                   K.Key_F: lambda: self.request.emit("find"),
                   K.Key_K: lambda: self.clear_scrollback(True),
                   K.Key_Left: lambda: self.request.emit("move_left"),
                   K.Key_Right: lambda: self.request.emit("move_right"),
                   K.Key_Plus: lambda: self.set_zoom(1), K.Key_Equal: lambda: self.set_zoom(1),
                   K.Key_Up: lambda: self.scroll_lines(1), K.Key_Down: lambda: self.scroll_lines(-1),
                   }.get(k)
        elif mods == M.ShiftModifier:
            act = {K.Key_Left: lambda: self.request.emit("prev_tab"),
                   K.Key_Right: lambda: self.request.emit("next_tab"),
                   K.Key_PageUp: lambda: self.scroll_lines(self.screen.lines - 1),
                   K.Key_PageDown: lambda: self.scroll_lines(-(self.screen.lines - 1)),
                   K.Key_Up: lambda: self.scroll_lines(1),
                   K.Key_Down: lambda: self.scroll_lines(-1),
                   K.Key_Home: lambda: self.scroll_lines(len(self.screen.history)),
                   K.Key_End: self._to_bottom,
                   K.Key_Insert: lambda: self.paste(selection=True),
                   K.Key_F3: lambda: self.request.emit("find_prev"),
                   }.get(k)
        elif mods == M.ControlModifier:
            act = {K.Key_Plus: lambda: self.set_zoom(1), K.Key_Equal: lambda: self.set_zoom(1),
                   K.Key_Minus: lambda: self.set_zoom(-1)}.get(k)
        elif mods == M.ControlModifier | M.AltModifier:
            act = {K.Key_0: lambda: self.set_zoom(None)}.get(k)
        elif mods == M.AltModifier and K.Key_1 <= k <= K.Key_9:
            n = k - K.Key_1
            act = lambda: self.request.emit(f"tab:{n}")
        elif not mods and k == K.Key_F3:
            act = lambda: self.request.emit("find_next")
        else:
            act = None
        if act:
            act()
            return True
        return False

    def keyPressEvent(self, e):
        if self._konsole_shortcut(e):
            return
        data = self._encode_key(e)
        if data:
            self.blink_on = True
            self.sel = None
            self._to_bottom()
            self.send(data)

    def inputMethodEvent(self, e):
        if e.commitString():
            self._to_bottom()
            self.send(e.commitString())

    def _encode_key(self, e) -> bytes:
        K, M = Qt.Key, Qt.KeyboardModifier
        k, mods, text = e.key(), e.modifiers(), e.text()
        shift = bool(mods & M.ShiftModifier)
        alt = bool(mods & M.AltModifier)
        ctrl = bool(mods & M.ControlModifier)
        m = 1 + shift + 2 * alt + 4 * ctrl
        app = APP_CURSOR in self.screen.mode
        arrows = {K.Key_Up: "A", K.Key_Down: "B", K.Key_Right: "C", K.Key_Left: "D",
                  K.Key_Home: "H", K.Key_End: "F"}
        if k in arrows:
            L = arrows[k]
            if m > 1:
                return f"\x1b[1;{m}{L}".encode()
            return (("\x1bO" if app else "\x1b[") + L).encode()
        tilde = {K.Key_Insert: 2, K.Key_Delete: 3, K.Key_PageUp: 5, K.Key_PageDown: 6,
                 K.Key_F5: 15, K.Key_F6: 17, K.Key_F7: 18, K.Key_F8: 19, K.Key_F9: 20,
                 K.Key_F10: 21, K.Key_F11: 23, K.Key_F12: 24}
        if k in tilde:
            n = tilde[k]
            return (f"\x1b[{n};{m}~" if m > 1 else f"\x1b[{n}~").encode()
        fkeys = {K.Key_F1: "P", K.Key_F2: "Q", K.Key_F3: "R", K.Key_F4: "S"}
        if k in fkeys:
            return (f"\x1b[1;{m}{fkeys[k]}" if m > 1 else f"\x1bO{fkeys[k]}").encode()
        esc = b"\x1b" if alt else b""
        if k in (K.Key_Return, K.Key_Enter):
            return esc + b"\r"
        if k == K.Key_Backspace:
            return esc + (b"\x08" if ctrl else b"\x7f")
        if k == K.Key_Backtab or (k == K.Key_Tab and shift):
            return b"\x1b[Z"
        if k == K.Key_Tab:
            return esc + b"\t"
        if k == K.Key_Escape:
            return b"\x1b"
        if ctrl:
            if K.Key_A <= k <= K.Key_Z:
                return esc + bytes([k - K.Key_A + 1])
            special = {K.Key_Space: 0, K.Key_At: 0, K.Key_2: 0, K.Key_BracketLeft: 27,
                       K.Key_3: 27, K.Key_Backslash: 28, K.Key_4: 28, K.Key_BracketRight: 29,
                       K.Key_5: 29, K.Key_AsciiCircum: 30, K.Key_6: 30, K.Key_Underscore: 31,
                       K.Key_7: 31, K.Key_Slash: 31, K.Key_8: 127}
            if k in special:
                return esc + bytes([special[k]])
        if text:
            return esc + text.encode()
        return b""


class TerminalTabs(QWidget):
    """Konsole-style tabbed terminal panel with a find bar."""
    empty = pyqtSignal()

    def __init__(self, profile: dict, audit, max_tabs: int = 8, parent=None):
        super().__init__(parent)
        self.profile, self.audit, self.max_tabs = profile, audit, max_tabs
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        self.tabs = QTabWidget(self)
        self.tabs.setDocumentMode(True)
        self.tabs.setMovable(True)
        self.tabs.setTabPosition(QTabWidget.TabPosition.South)   # Konsole's tab bar sits below
        self.tabs.tabCloseRequested.connect(self.close_tab)
        self.tabs.currentChanged.connect(lambda _: self.current() and self.current().setFocus())
        plus = QToolButton(self, objectName="flat")
        plus.setIcon(theme.icon("plus"))
        plus.setToolTip("New tab  (Ctrl+Shift+T)")
        plus.clicked.connect(self.new_tab)
        self.tabs.setCornerWidget(plus, Qt.Corner.BottomRightCorner)
        lay.addWidget(self.tabs, 1)

        self.find = QWidget(self)
        fl = QHBoxLayout(self.find)
        fl.setContentsMargins(6, 3, 6, 3)
        fl.addWidget(QLabel("Find:"))
        self.find_edit = QLineEdit(self.find)
        self.find_edit.setPlaceholderText("text in scrollback  (Enter = older, Shift+Enter = newer)")
        self.find_edit.returnPressed.connect(lambda: self.find_step(-1))
        fl.addWidget(self.find_edit, 1)
        self.find_info = QLabel("", self.find)
        self.find_info.setProperty("muted", True)
        fl.addWidget(self.find_info)
        close = QToolButton(self.find, objectName="flat")
        close.setIcon(theme.icon("x"))
        close.clicked.connect(self.hide_find)
        fl.addWidget(close)
        self.find.hide()
        lay.addWidget(self.find)
        self._find_pos = None

    def views(self) -> list[TerminalView]:
        return [self.tabs.widget(i) for i in range(self.tabs.count())]

    def current(self) -> TerminalView | None:
        return self.tabs.currentWidget()

    def new_tab(self):
        if self.tabs.count() >= self.max_tabs:
            return None
        try:
            v = TerminalView(self.profile, self.tabs)
        except OSError as ex:
            self.audit("term.open", {}, f"error: {ex}")
            return None
        i = self.tabs.addTab(v, v.title)
        x = QToolButton(objectName="flat")
        x.setIcon(theme.icon("x", px=10))
        x.setFixedSize(16, 16)
        x.setToolTip("Close tab  (Ctrl+Shift+W)")
        x.clicked.connect(lambda _=False, v=v: self.close_tab(self.tabs.indexOf(v)))
        self.tabs.tabBar().setTabButton(i, self.tabs.tabBar().ButtonPosition.RightSide, x)
        self.tabs.setCurrentIndex(i)
        v.titleChanged.connect(lambda t, v=v: self._retitle(v, t))
        v.finished.connect(lambda v=v: self._finished(v))
        v.request.connect(lambda r, v=v: self._request(v, r))
        v.setFocus()
        self.audit("term.open", {"pid": v.session.pid}, "ok")
        return v

    def _retitle(self, v, t):
        i = self.tabs.indexOf(v)
        if i >= 0:
            self.tabs.setTabText(i, t)

    def _finished(self, v):
        self.close_tab(self.tabs.indexOf(v))

    def close_tab(self, i: int):
        if i < 0:
            return
        v = self.tabs.widget(i)
        secs = int(time.time() - v.session.started)
        self.audit("term.close", {"pid": v.session.pid, "seconds": secs}, "ok")
        self.tabs.removeTab(i)
        v.close_session()
        v.deleteLater()
        if not self.tabs.count():
            self.empty.emit()

    def close_all(self):
        while self.tabs.count():
            self.close_tab(0)

    def _request(self, v, r: str):
        n, i = self.tabs.count(), self.tabs.indexOf(v)
        bar = self.tabs.tabBar()
        if r == "new_tab":
            self.new_tab()
        elif r == "close_tab":
            self.close_tab(i)
        elif r == "next_tab":
            self.tabs.setCurrentIndex((i + 1) % n)
        elif r == "prev_tab":
            self.tabs.setCurrentIndex((i - 1) % n)
        elif r == "move_left" and i > 0:
            bar.moveTab(i, i - 1)
        elif r == "move_right" and i < n - 1:
            bar.moveTab(i, i + 1)
        elif r.startswith("tab:"):
            j = int(r[4:])
            if j < n:
                self.tabs.setCurrentIndex(j)
        elif r == "find":
            self.show_find()
        elif r == "find_next":
            self.find_step(-1)
        elif r == "find_prev":
            self.find_step(1)

    def show_find(self):
        self.find.show()
        self.find_edit.setFocus()
        self.find_edit.selectAll()
        self._find_pos = None

    def hide_find(self):
        self.find.hide()
        v = self.current()
        if v:
            v.setFocus()

    def keyPressEvent(self, e):
        if e.key() == Qt.Key.Key_Escape and self.find.isVisible():
            self.hide_find()
            return
        if (self.find_edit.hasFocus() and e.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter)
                and e.modifiers() & Qt.KeyboardModifier.ShiftModifier):
            self.find_step(1)
            return
        super().keyPressEvent(e)

    def find_step(self, direction: int):
        """direction -1: older (up), +1: newer (down). Case-insensitive."""
        v = self.current()
        q = self.find_edit.text().lower()
        if not v or not q:
            return
        first, last = v._first_g(), v.screen.pushed + v.screen.lines - 1
        if self._find_pos is None:
            g, col = (last, 1 << 30) if direction < 0 else (first, -1)
        else:
            g, col = self._find_pos
        while first <= g <= last:
            t = v._line_text(g).lower()
            hits = [m.start() for m in re.finditer(re.escape(q), t)]
            hits = [h for h in hits if (h < col if direction < 0 else h > col)]
            if hits:
                h = hits[-1] if direction < 0 else hits[0]
                self._find_pos = (g, h)
                v.sel = ((g, h), (g, h + len(q)))
                # scroll so the hit sits mid-view
                above = v.screen.pushed - g          # lines from hit to top of live screen
                v.offset = max(0, min(len(v.screen.history), above + v.screen.lines // 2))
                v._sync_bar()
                v.update()
                self.find_info.setText("")
                return
            g += direction
            col = (1 << 30) if direction < 0 else -1
        self.find_info.setText("not found")
