"""Offline checks for the demo's own PASS/FAIL logic: it must reject broken results, not only accept good ones."""
import base64, contextlib, io, json, unittest
import demo

DENY = {"error": {"code": -32002, "message": "Tool Execution Denied: Tool call not allowed due to policy enforcement"}}
ALLOW = {"result": {"content": [{"type": "text", "text": "{}"}]}}


def run_with(status, body, invoked, expect, tool="shop___free_smoothie"):
    snapshots = iter([{"old": "x"}, {"old": "x", **{f"new{i}": tool for i in range(invoked)}}])
    demo.call = lambda *a: (status, body)
    demo.ledger = lambda: next(snapshots)
    with contextlib.redirect_stdout(io.StringIO()):
        return demo.run("case", "gw", "tok", "free_smoothie", "customer", expect)


def fake_token(groups):
    claims = {"cognito:groups": groups} if groups else {}
    return "h." + base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=") + ".s"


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

    def test_documented_denial_shape(self):
        body = {"result": {"isError": True, "content": [{"text": "denied due to policy enforcement"}]}}
        self.assertEqual(demo.verdict(200, body)[0], "DENIED")

    def test_error_flag_without_content_is_not_allowed(self):
        self.assertEqual(demo.verdict(200, {"result": {"isError": True}})[0], "ERROR")

    def test_denied_but_target_ran_fails(self):
        self.assertFalse(run_with(200, DENY, 1, "DENIED"))

    def test_allowed_but_target_never_ran_fails(self):
        self.assertFalse(run_with(200, ALLOW, 0, "ALLOWED"))

    def test_wrong_tool_recorded_fails(self):
        self.assertFalse(run_with(200, ALLOW, 1, "ALLOWED", tool="shop___refund"))

    def test_token_groups_are_checked(self):
        self.assertTrue(demo.expect_groups(fake_token(["staff", "barista"]), "barista", "staff"))
        for have, want in [([], ["staff"]), (["staff"], []), (["staff-applicant"], ["staff"])]:
            with self.assertRaises(SystemExit):
                demo.expect_groups(fake_token(have), *want)

    def test_wrong_verdict_fails(self):
        self.assertFalse(run_with(200, ALLOW, 1, "DENIED"))
        self.assertFalse(run_with(200, DENY, 0, "ALLOWED"))


if __name__ == "__main__":
    unittest.main()
