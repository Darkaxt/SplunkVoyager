"""The screen dims while the user is idle, whatever the jobs do, and comes back on input. Simulated hardware only:
no test reads or sets a real screen."""
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from voyager import screen_dim, voyager_settings  # noqa: E402


class Panel:
    def __init__(self, level=70, levels=(0, 10, 40, 70, 100), works=True):
        self.level, self.levels, self.works, self.sets = level, list(levels), works, []

    def lowest(self):
        return self.levels[0] if self.works else None

    def get(self):
        return self.level if self.works else None

    def set(self, v):
        self.sets.append(v)
        self.level = v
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

    def test_idle_with_no_jobs_dims_once_and_input_brings_the_level_back(self):
        p = Panel()
        d = self.dimmer(p)
        self.idle = 299
        d.tick()
        self.assertEqual(p.sets, [])                 # not yet
        self.idle = 300
        d.tick()
        self.idle = 900
        d.tick()
        self.assertEqual(p.sets, [0])                # once, to the lowest
        self.assertTrue(self.state.exists())
        self.idle = 0.2                              # input
        d.tick()
        self.assertEqual((p.sets, p.level), ([0, 70], 70))
        self.assertFalse(self.state.exists())
        self.idle = 400                              # the next idle period dims again
        d.tick()
        self.assertEqual(p.sets, [0, 70, 0])

    def test_a_level_the_user_sets_while_dimmed_is_kept(self):
        p = Panel()
        d = self.dimmer(p)
        self.idle = 600
        d.tick()
        p.level = 40                                 # brightness keys
        self.idle = 0
        d.tick()
        self.assertEqual((p.sets, p.level), ([0], 40))

    def test_turning_it_off_brings_the_level_back(self):
        p = Panel()
        d = self.dimmer(p)
        self.idle = 600
        d.tick()
        self.mins = 0
        d.tick()
        d.tick()
        self.assertEqual((p.sets, p.level), ([0, 70], 70))

    def test_closing_restores_but_an_update_restart_hands_the_dim_screen_over(self):
        p = Panel()
        d = self.dimmer(p)
        self.idle = 600
        d.tick()
        stop = threading.Event()
        stop.set()
        d.run(stop, restarting=lambda: True)
        self.assertEqual((p.level, p.sets), (0, [0]))     # no flash at the restart
        d2 = self.dimmer(p)                               # the next process takes it over
        d2.tick()
        self.assertEqual(p.sets, [0])
        self.idle = 0
        d2.tick()
        self.assertEqual(p.level, 70)
        self.idle = 600
        d2.tick()
        d2.run(stop)                                      # closing the app
        self.assertEqual(p.level, 70)

    def test_a_changed_screen_is_not_taken_over_after_a_restart(self):
        p = Panel()
        d = self.dimmer(p)
        self.idle = 600
        d.tick()
        p.level = 40                                 # changed between the two processes
        self.idle = 0
        self.dimmer(p).tick()
        self.assertEqual(p.level, 40)
        self.assertFalse(self.state.exists())

    def test_unsupported_or_already_lowest_screens_are_left_alone(self):
        logs = []
        p = Panel(works=False)
        d = self.dimmer(p, log=logs.append)
        self.idle = 600
        self.assertEqual(d.tick(), 60.0)
        d.tick()
        self.assertEqual((p.sets, len(logs)), ([], 1))
        low = Panel(level=0)
        d = self.dimmer(low)
        d.tick()
        self.idle = 0
        d.tick()
        self.assertEqual(low.sets, [])

    def test_setting_defaults_to_five_minutes_and_zero_turns_it_off(self):
        with tempfile.TemporaryDirectory() as td, \
                mock.patch.object(voyager_settings, "SETTINGS_PATH", Path(td) / "settings.json"):
            self.assertEqual(voyager_settings.load()["dim_idle_minutes"], 5)
            self.assertEqual(voyager_settings.save({"dim_idle_minutes": "0"})["dim_idle_minutes"], 0)
            self.assertEqual(voyager_settings.save({"dim_idle_minutes": 999})["dim_idle_minutes"], 240)


if __name__ == "__main__":
    unittest.main()
