"""Stage E (c): the report's auth pass keeps one copy of each repeated input, not one per event."""
import unittest

from voyager.analyzers import incident
from voyager.analyzers.incident.temporal import PrincipalResolver

T = 1_767_225_600


class ResolverInputsTest(unittest.TestCase):
    def test_a_repeated_input_is_kept_once(self):
        r = PrincipalResolver()
        for _ in range(1000):
            r.observe("CORP\\jdoe", domain="CORP", host="ws1.example", sid="", scope="auth")
        r.observe("jdoe@corp.example", host="ws1.example", scope="auth")
        self.assertEqual(len(r._records), 2)

    def test_answers_match_one_observation_of_each_input(self):
        inputs = [("CORP\\jdoe", "CORP", "ws1.example", "", "auth"), ("jdoe", "corp", "", "", "auth"),
                  ("jdoe", "corp", "", "", "step"), ("administrator", "", "ws2.example", "", "auth"),
                  ("CORP\\asmith", "", "", "S-1-5-21-1", "auth"), ("asmith@corp.example", "", "", "S-1-5-21-1", "cred")]
        once, many = PrincipalResolver(), PrincipalResolver()
        for a, d, h, s, sc in inputs:
            once.observe(a, domain=d, host=h, sid=s, scope=sc)
        for _ in range(50):
            for a, d, h, s, sc in inputs:
                many.observe(a, domain=d, host=h, sid=s, scope=sc)
        self.assertEqual(once.context_free_aliases(), many.context_free_aliases())
        for a, d, h, s, _ in inputs:
            self.assertEqual(once.resolve(a, domain=d, host=h, sid=s), many.resolve(a, domain=d, host=h, sid=s))
        self.assertEqual(many.resolve("jdoe"), once.resolve("jdoe"))

    def test_a_later_observation_still_changes_the_answer(self):
        r = PrincipalResolver()
        r.observe("CORP\\jdoe", domain="CORP", scope="auth")
        self.assertEqual(r.resolve("jdoe"), "corp\\jdoe")
        r.observe("OTHER\\jdoe", domain="OTHER", scope="auth")      # now ambiguous: the bare name stays bare
        self.assertEqual(r.resolve("jdoe"), "jdoe")


class LogonTimesTest(unittest.TestCase):
    def events(self):
        return [dict(t=T + 5, result="success", sourcetype="access"), dict(t=T + 1, result="failure", sourcetype="access"),
                dict(t=T + 2, result="locked", sourcetype="access"), dict(t=None, result="success", sourcetype="access"),
                dict(t=T + 3, result="success", sourcetype="")]

    def test_times_are_numbers_per_source_and_outcome(self):
        times = incident.logon_times(self.events())
        self.assertEqual(times, {"access": [[T + 5], [T + 1, T + 2]], "": [[T + 3], []]})

    def test_a_change_counts_its_own_source_inside_its_window(self):
        res = {"logons": {"times": incident.logon_times(self.events())}}
        self.assertEqual(incident._logons_in(res, dict(t0=T, t1=T + 2, st="access")), "0 successful and 2 failed logons")
        self.assertEqual(incident._logons_in(res, dict(t0=T, t1=T + 9, st="access")), "1 successful and 2 failed logons")
        self.assertEqual(incident._logons_in(res, dict(t0=T + 6, t1=T + 9, st="access")), "")
        self.assertEqual(incident._logons_in(res, dict(t0=T, t1=T + 9, st="")), "1 successful and 0 failed logons")


if __name__ == "__main__":
    unittest.main()
