"""Dim the laptop screen to its lowest level while the user is idle, and bring it back on their next input.

Runs for as long as Voyager runs, whatever its jobs do: starting or ending a job never changes the brightness, and
the existing keep-awake (voyager.keep_awake) stays job-bound. Idle is Windows' own last-input time for the session
(GetLastInputInfo), not activity in a browser tab. Brightness is the built-in panel's, through the display driver's
brightness control (IOCTL_VIDEO_*_DISPLAY_BRIGHTNESS on \\\\.\\LCD): no power-plan change, no simulated input, no
elevation. A screen without that control (most external monitors, some drivers) is left alone.

- Dims once per idle period, both the plugged-in (AC) and the battery (DC) level, each remembered on its own; an
  already lowest screen is left alone.
- On input, each remembered level comes back, unless the user changed that level while it was dimmed (their choice
  stays). The same when dimming is turned off (0 minutes) or Voyager closes.
- The remembered levels are written to a small state file BEFORE the screen is dimmed and dropped only once they are
  back (or the user overrode them): a failed read or write keeps them pending and retries, and the next process takes
  them over. So an automatic update restart keeps the screen dimmed (no bright flash), and a crash or driver hiccup
  never strands it at the minimum."""
from __future__ import annotations

import ctypes
import json
import os
import sys
import threading
from pathlib import Path

_IOCTL_QUERY_SUPPORTED = 0x230494       # IOCTL_VIDEO_QUERY_SUPPORTED_BRIGHTNESS
_IOCTL_QUERY = 0x230498                 # IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS
_IOCTL_SET = 0x23049C                   # IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS
_POLICY_BOTH = 3                        # DISPLAYPOLICY_BOTH: AC and DC levels


class LcdPanel:
    """The built-in panel's brightness (0-100) through the display driver. `get` gives (ac, dc), `set(ac, dc)` sets
    both; `None`/False when the driver can't."""

    def __init__(self):
        self.levels = None

    def _io(self, code, inbuf=b"", outlen=0):
        if sys.platform != "win32":
            return None
        k32 = ctypes.windll.kernel32
        k32.CreateFileW.restype = ctypes.c_void_p
        h = k32.CreateFileW("\\\\.\\LCD", 0xC0000000, 3, None, 3, 0, None)   # read/write, share read/write
        if not h or h == ctypes.c_void_p(-1).value:
            return None
        try:
            ib = ctypes.create_string_buffer(inbuf, len(inbuf)) if inbuf else None
            ob = ctypes.create_string_buffer(outlen) if outlen else None
            got = ctypes.c_ulong(0)
            ok = k32.DeviceIoControl(ctypes.c_void_p(h), code, ib, len(inbuf), ob, outlen, ctypes.byref(got), None)
            return (ob.raw[:got.value] if ob else b"") if ok else None
        finally:
            k32.CloseHandle(ctypes.c_void_p(h))

    def lowest(self):
        if not self.levels:                     # a failed query is asked again next time
            raw = self._io(_IOCTL_QUERY_SUPPORTED, outlen=256)
            self.levels = sorted(set(raw)) if raw else None
        return self.levels[0] if self.levels else None

    def get(self):
        raw = self._io(_IOCTL_QUERY, outlen=3)
        return (raw[1], raw[2]) if raw and len(raw) >= 3 else None

    def set(self, ac, dc):
        lv = [max(0, min(100, int(x))) for x in (ac, dc)]
        return self._io(_IOCTL_SET, bytes((_POLICY_BOTH, lv[0], lv[1]))) is not None


def idle_seconds():
    """Seconds since the last keyboard or mouse input in this Windows session (0 elsewhere)."""
    if sys.platform != "win32":
        return 0.0

    class _LII(ctypes.Structure):
        _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]
    lii = _LII(ctypes.sizeof(_LII), 0)
    if not ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
        return 0.0
    now = ctypes.windll.kernel32.GetTickCount() & 0xFFFFFFFF
    return ((now - lii.dwTime) & 0xFFFFFFFF) / 1000.0


class ScreenDimmer:
    """One loop for the life of the app. `minutes()` reads the setting (0 = off); `panel` and `idle` are the
    hardware, replaced by simulated ones in tests."""

    def __init__(self, minutes, state_path, panel=None, idle=idle_seconds, log=None):
        self.minutes = minutes
        self.state_path = Path(state_path)
        self.panel = panel if panel is not None else LcdPanel()
        self.idle = idle
        self.log = log
        self.prior = None           # (ac, dc) the user had, while we owe it back
        self.low = None             # the level we set
        self.done = False           # this idle period is handled (dimmed, lowest already, or couldn't)
        self.backoff = False        # the screen can't be read or set: try again once a minute
        self._said = set()
        try:
            st = json.loads(self.state_path.read_text(encoding="utf-8"))
            self.prior, self.low = (int(st["prior"][0]), int(st["prior"][1])), int(st["low"])
            self.done = True        # taken over from the process before: restored on the first input
        except (OSError, ValueError, KeyError, TypeError, IndexError):
            pass

    def _say(self, key, msg):
        if key not in self._said and self.log:
            self._said.add(key)
            self.log(msg)

    def _save(self):
        tmp = self.state_path.with_name(self.state_path.name + ".tmp")
        tmp.write_text(json.dumps({"prior": list(self.prior), "low": self.low}), encoding="utf-8")
        os.replace(tmp, self.state_path)

    def _drop(self):
        self.prior = self.low = None
        try:
            self.state_path.unlink()
        except FileNotFoundError:
            pass

    def _dim(self):
        low, cur = self.panel.lowest(), self.panel.get()
        if low is None or cur is None:
            self.backoff = True
            self._say("read", "Screen dimming: this screen's brightness can't be read; leaving it as it is")
            return
        self.backoff = False
        self.done = True
        if max(cur) <= low:
            return                  # already as low as it goes: nothing to dim, nothing to bring back
        self.prior, self.low = cur, low
        try:
            self._save()            # remembered before the screen changes, so nothing can strand it
        except OSError:
            self.prior = self.low = None
            self._say("save", "Screen dimming: can't keep the screen's level; not dimming")
            return
        if not self.panel.set(low, low):
            self.backoff = True     # stays pending: if it did change after all, the next input gives it back
            self._say("set", "Screen dimming: this screen's brightness can't be set; leaving it as it is")

    def restore(self):
        """Give back each level the user had, unless they changed it meanwhile. True when nothing is owed any more;
        on a failed read or write the levels stay pending (and in the state file) for the next try."""
        if self.prior is None:
            return True
        cur = self.panel.get()
        if cur is None:
            return False
        want = tuple(p if c == self.low else c for p, c in zip(self.prior, cur))
        if want != cur and not self.panel.set(*want):
            return False
        self._drop()
        return True

    def tick(self):
        """One check; returns seconds until the next one is worth doing."""
        try:
            mins = float(self.minutes() or 0)
        except (TypeError, ValueError):
            mins = 0.0
        idle = self.idle()
        if mins <= 0 or idle < mins * 60:           # off, or input since: give the screen back
            if not self.restore():                  # still owed: no new dim may overwrite what is owed
                self._say("restore", "Screen dimming: can't give the screen its level back yet; retrying")
                return 5.0
            self.done = False
            return 5.0 if mins <= 0 else max(0.5, min(5.0, mins * 60 - idle))
        if self.prior is None and not self.done:   # never dim again while a level is still owed
            self._dim()
            if self.backoff:
                return 60.0
        return 0.5                                  # idle: notice the first input quickly

    def run(self, stop_event: threading.Event, restarting=lambda: False):
        try:
            while not stop_event.is_set():
                try:
                    wait = self.tick()
                except Exception as e:      # never take the app down for the screen
                    self._say("error", f"Screen dimming check error: {type(e).__name__}: {e}")
                    wait = 5.0
                if stop_event.wait(wait):
                    break
        finally:
            if not restarting():            # an update restart keeps it dimmed for the next process
                for _ in range(3):          # closing: a few tries; what is still owed stays in the state file
                    try:
                        if self.restore():
                            break
                    except Exception:
                        pass
