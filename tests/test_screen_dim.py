"""The screen dims while the user is idle, whatever the jobs do, and comes back on input. Simulated hardware only:
no test reads or sets a real screen."""
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import screen_dim, voyager_settings  # noqa: E402


class Panel:
    """A simulated panel with a plugged-in (AC) and a battery (DC) level."""

    def __init__(self, ac=70, dc=40, low=0):
        self.ac, self.dc, self.low = ac, dc, low
        self.sets, self.can_read, self.can_set = [], True, True

    def lowest(self):
        return self.low if self.can_read else None

    def get(self):
        return (self.ac, self.dc) if self.can_read else None

    def set(self, ac, dc):
        if not self.can_set:
            return False
        self.sets.append((ac, dc))
        self.ac, self.dc = ac, dc
        return True


class DimTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state = Path(self.tmp.name) / "screen_dim.json"
        self.idle = 0.0
        self.mins = 5

    def dimmer(self, panel, log=None):
        return screen_dim.ScreenDimmer(lambda: self.mins, self.state, panel=panel, idle=lambda: self.idle, log=log)

    def test_idle_with_no_jobs_dims_once_and_input_brings_both_levels_back(self):
        p = Panel()
        d = self.dimmer(p)
        self.idle = 299
        d.tick()
        self.assertEqual(p.sets, [])                 # not yet
        self.idle = 300
        d.tick()
        self.idle = 900
        d.tick()
        self.assertEqual(p.sets, [(0, 0)])           # once, to the lowest
        self.assertTrue(self.state.exists())
        self.idle = 0.2                              # input
        d.tick()
        self.assertEqual(((p.ac, p.dc), self.state.exists()), ((70, 40), False))   # battery level kept apart
        self.idle = 400                              # the next idle period dims again
        d.tick()
        self.assertEqual(p.sets[-1], (0, 0))

    def test_a_level_the_user_sets_while_dimmed_is_kept_the_other_comes_back(self):
        p = Panel()
        d = self.dimmer(p)
        self.idle = 600
        d.tick()
        p.ac = 40                                    # brightness keys while plugged in
        self.idle = 0
        d.tick()
        self.assertEqual((p.ac, p.dc), (40, 40))     # AC is the user's, DC (still dimmed) is given back

    def test_turning_it_off_brings_the_level_back(self):
        p = Panel()
        d = self.dimmer(p)
        self.idle = 600
        d.tick()
        self.mins = 0
        d.tick()
        d.tick()
        self.assertEqual(((p.ac, p.dc), len(p.sets)), ((70, 40), 2))

    def test_closing_restores_but_an_update_restart_hands_the_dim_screen_over(self):
        p = Panel()
        d = self.dimmer(p)
        self.idle = 600
        d.tick()
        stop = threading.Event()
        stop.set()
        d.run(stop, restarting=lambda: True)
        self.assertEqual(((p.ac, p.dc), p.sets), ((0, 0), [(0, 0)]))   # no flash at the restart
        d2 = self.dimmer(p)                               # the next process takes it over
        d2.tick()
        self.assertEqual(p.sets, [(0, 0)])
        self.idle = 0
        d2.tick()
        self.assertEqual((p.ac, p.dc), (70, 40))
        self.idle = 600
        d2.tick()
        d2.run(stop)                                      # closing the app
        self.assertEqual((p.ac, p.dc), (70, 40))

    def test_a_screen_changed_between_processes_is_left_as_the_user_set_it(self):
        p = Panel()
        self.idle = 600
        self.dimmer(p).tick()
        p.ac, p.dc = 40, 30
        self.idle = 0
        self.dimmer(p).tick()
        self.assertEqual(((p.ac, p.dc), self.state.exists()), ((40, 30), False))

    def test_a_failed_restore_stays_owed_and_is_retried_even_across_a_restart(self):
        logs = []
        p = Panel()
        d = self.dimmer(p, log=logs.append)
        self.idle = 600
        d.tick()
        p.can_read = False                           # driver hiccup at the input
        self.idle = 0
        d.tick()
        d.tick()
        self.assertEqual(((p.ac, p.dc), self.state.exists(), len(logs)), ((0, 0), True, 1))
        stop = threading.Event()
        stop.set()
        d.run(stop)                                  # closing while it still fails: kept for the next process
        self.assertTrue(self.state.exists())
        p.can_read = True
        self.dimmer(p).tick()                        # next start, user active
        self.assertEqual(((p.ac, p.dc), self.state.exists()), ((70, 40), False))

    def test_a_level_still_owed_is_never_overwritten_by_the_next_dim(self):
        p = Panel()
        d = self.dimmer(p)
        self.idle = 600
        d.tick()                                     # (70, 40) -> (0, 0)
        p.ac = 30                                    # the user's own AC level
        p.can_read = False                           # restore fails while the user is active
        self.idle = 0
        d.tick()
        p.can_read = True                            # the driver is back at the next idle threshold
        self.idle = 600
        d.tick()
        self.assertEqual(p.sets, [(0, 0)])           # no second dim over the owed levels
        self.idle = 0
        d.tick()
        self.assertEqual((p.ac, p.dc), (30, 40))     # the user's AC kept, the battery level given back

    def test_a_crash_between_remembering_and_dimming_changes_nothing(self):
        p = Panel()
        p.can_set = False                            # the level is saved first, then the set never lands
        self.idle = 600
        self.dimmer(p).tick()
        self.assertTrue(self.state.exists())
        p.can_set = True
        self.idle = 0
        self.dimmer(p).tick()                        # next process: the screen is still the user's
        self.assertEqual(((p.ac, p.dc), p.sets, self.state.exists()), ((70, 40), [], False))

    def test_unwritable_or_unreadable_screens_back_off_log_once_and_recover(self):
        logs = []
        p = Panel()
        p.can_set = False
        d = self.dimmer(p, log=logs.append)
        self.idle = 600
        self.assertEqual(d.tick(), 60.0)
        self.assertEqual(d.tick(), 0.5)              # this idle period is done: no write every half second
        self.assertEqual((p.sets, len(logs)), ([], 1))
        self.state.unlink()                          # another machine: nothing owed from before
        q = Panel()
        q.can_read = False
        d = self.dimmer(q, log=logs.append)
        self.assertEqual(d.tick(), 60.0)
        d.tick()
        q.can_read = True                            # the driver is back: dims, at the normal cadence
        self.assertEqual(d.tick(), 0.5)
        self.assertEqual((q.sets, len(logs)), ([(0, 0)], 2))

    def test_an_already_lowest_screen_is_left_alone(self):
        p = Panel(ac=0, dc=0)
        d = self.dimmer(p)
        self.idle = 600
        d.tick()
        self.idle = 0
        d.tick()
        self.assertEqual(p.sets, [])

    def test_setting_defaults_to_five_minutes_and_zero_turns_it_off(self):
        with tempfile.TemporaryDirectory() as td, \
                mock.patch.object(voyager_settings, "SETTINGS_PATH", Path(td) / "settings.json"):
            self.assertEqual(voyager_settings.load()["dim_idle_minutes"], 5)
            self.assertEqual(voyager_settings.save({"dim_idle_minutes": "0"})["dim_idle_minutes"], 0)
            self.assertEqual(voyager_settings.save({"dim_idle_minutes": 999})["dim_idle_minutes"], 240)

    def test_the_dimming_thread_needs_nothing_start_application_binds_later(self):
        """A free variable of the thread that start_application assigns after starting it is unbound when the
        thread runs first: it must import what it uses itself."""
        code = compile((ROOT / "run.py").read_text(encoding="utf-8"), "run.py", "exec")

        def find(c, name):
            for k in c.co_consts:
                if isinstance(k, types.CodeType):
                    if k.co_name == name:
                        return k
                    got = find(k, name)
                    if got:
                        return got
        loop = find(code, "screen_dim_loop")
        self.assertIsNotNone(loop)
        self.assertEqual(set(loop.co_freevars) - {"awake_stop", "RESTART", "logger"}, set())


if __name__ == "__main__":
    unittest.main()
