"""Offline checks for the demo's own PASS/FAIL logic: it must reject broken results, not only accept good ones."""
import contextlib, io, unittest
import demo

DENY = {"error": {"code": -32002, "message": "Tool Execution Denied: Tool call not allowed due to policy enforcement"}}
ALLOW = {"result": {"content": [{"type": "text", "text": "{}"}]}}


def run_with(status, body, invoked, expect):
    counts = iter([0, invoked])
    demo.call = lambda *a: (status, body)
    demo.ledger_count = lambda: next(counts)
    with contextlib.redirect_stdout(io.StringIO()):
        return demo.run("case", "gw", "tok", "free_smoothie", "intern", expect)


class Verdicts(unittest.TestCase):
    def test_good_results_pass(self):
        self.assertTrue(run_with(200, ALLOW, 1, "ALLOWED"))
        self.assertTrue(run_with(200, DENY, 0, "DENIED"))

    def test_other_failures_are_not_denials(self):
        for status, body in [(401, {"message": "Invalid Bearer token"}),
                             (200, {"error": {"code": -32602, "message": "Unknown tool"}}),
                             (500, {"raw": "boom"}),
                             (200, {"result": {"isError": True, "content": [{"text": "lambda crashed"}]}})]:
            self.assertEqual(demo.verdict(status, body)[0], "ERROR")
            self.assertFalse(run_with(status, body, 0, "DENIED"))

    def test_denied_but_target_ran_fails(self):
        self.assertFalse(run_with(200, DENY, 1, "DENIED"))

    def test_allowed_but_target_never_ran_fails(self):
        self.assertFalse(run_with(200, ALLOW, 0, "ALLOWED"))

    def test_wrong_verdict_fails(self):
        self.assertFalse(run_with(200, ALLOW, 1, "DENIED"))
        self.assertFalse(run_with(200, DENY, 0, "ALLOWED"))


if __name__ == "__main__":
    unittest.main()
