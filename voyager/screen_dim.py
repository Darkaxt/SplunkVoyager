"""Dim the laptop screen to its lowest level while the user is idle, and bring it back on their next input.

Runs for as long as Voyager runs, whatever its jobs do: starting or ending a job never changes the brightness, and
the existing keep-awake (voyager.keep_awake) stays job-bound. Idle is Windows' own last-input time for the session
(GetLastInputInfo), not activity in a browser tab. Brightness is the built-in panel's, through the display driver's
brightness control (IOCTL_VIDEO_*_DISPLAY_BRIGHTNESS on \\\\.\\LCD): no power-plan change, no simulated input, no
elevation. A screen without that control (most external monitors, some drivers) is left alone.

- Dims once per idle period, from the level the user has, remembered; an already lowest screen is left alone.
- On input, the remembered level comes back, unless the user changed the brightness while it was dimmed (their
  choice stays). The same when dimming is turned off (0 minutes) or Voyager closes.
- Across an automatic update restart the screen stays dimmed: the remembered level is kept in a small state file,
  and the next process takes it over instead of flashing the screen bright and dark again."""
from __future__ import annotations

import ctypes
import json
import sys
import threading
from pathlib import Path

_IOCTL_QUERY_SUPPORTED = 0x230494       # IOCTL_VIDEO_QUERY_SUPPORTED_BRIGHTNESS
_IOCTL_QUERY = 0x230498                 # IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS
_IOCTL_SET = 0x23049C                   # IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS
_POLICY_BOTH = 3                        # DISPLAYPOLICY_BOTH: AC and DC levels


class LcdPanel:
    """The built-in panel's brightness (0-100) through the display driver; `None` from `get` when unsupported."""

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
        if self.levels is None:
            raw = self._io(_IOCTL_QUERY_SUPPORTED, outlen=256)
            self.levels = sorted(set(raw)) if raw else []
        return self.levels[0] if self.levels else None

    def get(self):
        raw = self._io(_IOCTL_QUERY, outlen=3)
        if not raw or len(raw) < 3:
            return None
        return raw[1] if self._on_ac() else raw[2]

    def set(self, level):
        lv = max(0, min(100, int(level)))
        return self._io(_IOCTL_SET, bytes((_POLICY_BOTH, lv, lv))) is not None

    @staticmethod
    def _on_ac():
        class _SPS(ctypes.Structure):
            _fields_ = [("ac", ctypes.c_ubyte), ("flag", ctypes.c_ubyte), ("pct", ctypes.c_ubyte),
                        ("saver", ctypes.c_ubyte), ("life", ctypes.c_ulong), ("full", ctypes.c_ulong)]
        s = _SPS()
        if sys.platform == "win32" and ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(s)):
            return s.ac != 0
        return True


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
        self.prior = None           # the user's level while dimmed
        self.dim_level = None       # the level set when dimming
        self.unsupported = False
        self._adopt()

    def _say(self, msg):
        if self.log:
            self.log(msg)

    def _adopt(self):
        """Take over a dimmed screen from the process before an update restart."""
        try:
            st = json.loads(self.state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if self.panel.get() == st.get("dim_level") and st.get("prior") is not None:
            self.prior, self.dim_level = int(st["prior"]), int(st["dim_level"])
        else:
            self._forget()          # changed since: the user's choice stands

    def _forget(self):
        self.prior = self.dim_level = None
        try:
            self.state_path.unlink()
        except OSError:
            pass

    def _dim(self):
        low, cur = self.panel.lowest(), self.panel.get()
        if low is None or cur is None:
            if not self.unsupported:
                self.unsupported = True
                self._say("Screen dimming: this screen's brightness can't be set; leaving it as it is")
            return
        if cur <= low:
            self.dim_level = cur    # already as low as it goes: nothing to dim, nothing to bring back
            self.prior = None
            return
        if self.panel.set(low):
            self.prior, self.dim_level = cur, low
            try:
                self.state_path.write_text(json.dumps({"prior": cur, "dim_level": low}), encoding="utf-8")
            except OSError:
                pass

    def restore(self):
        """Bring back the user's level, unless they changed it while it was dimmed."""
        if self.prior is not None and self.panel.get() == self.dim_level:
            self.panel.set(self.prior)
        self._forget()

    def tick(self):
        """One check; returns seconds until the next one is worth doing."""
        try:
            mins = float(self.minutes() or 0)
        except (TypeError, ValueError):
            mins = 0.0
        if mins <= 0:
            if self.dim_level is not None:
                self.restore()
            return 5.0
        idle = self.idle()
        if self.dim_level is not None:              # dimmed (or found lowest): back on the first input
            if idle < mins * 60:
                self.restore()
                return 5.0
            return 0.5
        if idle >= mins * 60:
            self._dim()
            return 60.0 if self.unsupported else 0.5
        return max(0.5, min(5.0, mins * 60 - idle))

    def run(self, stop_event: threading.Event, restarting=lambda: False):
        try:
            while not stop_event.is_set():
                try:
                    wait = self.tick()
                except Exception as e:      # never take the app down for the screen
                    self._say(f"Screen dimming check error: {type(e).__name__}: {e}")
                    wait = 5.0
                if stop_event.wait(wait):
                    break
        finally:
            if not restarting():            # an update restart keeps it dimmed for the next process
                self.restore()
