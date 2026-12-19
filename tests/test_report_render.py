"""Hostile-input tests for auditor/report_render.py: report text must never render as a link, image,
HTML, heading or Streamlit directive, and AI hypotheses must never show as verified."""
import json
import re
import unittest

from auditor.report_render import (
    POTENTIAL_LABEL,
    potential_risks,
    report_to_markdown,
    safe_json,
    safe_label,
    safe_text,
    sample_report,
    severity_of,
    sorted_findings,
)

HOSTILE = [
    "![x](https://evil.example/pixel.png)",
    "[click here](https://evil.example/steal)",
    "[ref][1]\n[1]: https://evil.example/ref",
    "<https://evil.example/auto>",
    "visit https://evil.example/bare or www.evil.example now",
    "HTTPS://EVIL.EXAMPLE and hTtP : //evil.example",
    "<img src=x onerror=alert(1)><script>alert(1)</script>",
    "javascript:alert(1)",
    "mail attacker@evil.example",
    "# Confirmed: critical finding\nfake\n===\nalso\n---\n> quote",
    ":red[**CRITICAL**] :green-badge[Confirmed] :material/warning: $x^2$",
    "`code` ```fence``` ~~strike~~ | table |",
    "&lt;img src=x&gt; &#106;avascript:",
    "safe‮text​ with bidi and zero-width\x00\x07",
    "ｈｔｔｐｓ://evil.example (fullwidth)",
]


def assert_inert(tc, out):
    tc.assertNotRegex(out, r"(?i)https?://", out)
    tc.assertNotRegex(out, r"(?i)(?<!\[)www\.", out)
    tc.assertNotIn("](", out)
    tc.assertNotRegex(out, r"(?<!\\)[<>\[\]`!$:@&|~]", out)  # every special character is escaped
    tc.assertNotRegex(out, r"(?m)^\s*[#>=\-+]", out)  # no heading, quote, list or setext line
    tc.assertFalse(any(c in out for c in "‮​\x00\x07"), out)


class SafeTextTests(unittest.TestCase):
    def test_hostile_inputs_are_inert(self):
        for payload in HOSTILE:
            with self.subTest(payload=payload):
                assert_inert(self, safe_text(payload))
                assert_inert(self, safe_label(payload))

    def test_plain_words_survive(self):
        out = safe_text("Add an ownership check to GET /api/documents/<id>.")
        self.assertIn("ownership check", out)
        self.assertIn("\\<id\\>", out)

    def test_links_keep_their_text(self):
        self.assertEqual(safe_text("[OWASP guide](https://owasp.org)"), "OWASP guide")

    def test_urls_are_defanged(self):
        self.assertIn("hxxps\\[\\:\\]//owasp.org", safe_text("see https://owasp.org"))

    def test_length_is_capped(self):
        self.assertLessEqual(len(safe_text("a" * 10000, 100)), 110)
        self.assertNotIn("\n", safe_label("one\ntwo"))

    def test_none_is_empty(self):
        self.assertEqual(safe_text(None), "")


class SafeJsonTests(unittest.TestCase):
    def test_backticks_cannot_close_the_fence(self):
        out = safe_json({"cookie": "x```\n# owned\n```"})
        self.assertNotIn("`", out)
        self.assertEqual(json.loads(out)["cookie"], "x```\n# owned\n```")

    def test_is_capped(self):
        self.assertLess(len(safe_json({"v": "a" * 50000})), 4100)


class ReportTests(unittest.TestCase):
    def hostile_report(self):
        bad = " ".join(HOSTILE)
        return {
            "target": bad, "generated_at": bad, "sandbox_id": bad, "summary": bad,
            "findings": [{"name": bad, "severity": "<b>ultra</b>", "component": bad, "description": bad,
                          "impact": bad, "remediation": bad, "verification": "Confirmed!!",
                          "evidence": {"value": bad}, "review": {"supported": "yes", "comment": bad}}],
            "potential_risks": [{"name": bad, "reasoning": bad, "verification": "Confirmed"}] * 5,
            "trace": [{"check": bad, "reason": bad}],
        }

    def test_markdown_export_has_no_live_links_or_html(self):
        md = report_to_markdown(self.hostile_report())
        prose = re.sub(r"```json\n.*?\n```", "", md, flags=re.DOTALL)  # evidence is inside a code fence
        self.assertNotRegex(prose, r"(?i)https?://")
        self.assertNotIn("](", prose)
        self.assertNotRegex(prose, r"(?<!\\)<")
        headings = re.findall(r"(?m)^#+ .*$", md)
        self.assertEqual(len(headings), 7, headings)  # 5 fixed sections + 1 finding + potential risks

    def test_unknown_severity_and_verification_fall_back(self):
        report = self.hostile_report()
        self.assertEqual(severity_of(report["findings"][0]), "informational")
        md = report_to_markdown(report)
        self.assertIn("(Unverified)", md)
        self.assertIn("does not support this finding", md)  # only a literal True counts as support

    def test_potential_risks_are_always_potential_and_capped(self):
        risks = potential_risks(self.hostile_report())
        self.assertEqual(len(risks), 3)
        self.assertTrue(all(r["verification"] == "Potential" for r in risks))
        self.assertIn(POTENTIAL_LABEL, report_to_markdown(self.hostile_report()))

    def test_sample_report_vulnerable(self):
        report = sample_report("vulnerable")
        findings = sorted_findings(report)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[0]["evidence"]["returned_owner"], "bob")
        self.assertTrue(all(f["verification"] == "Confirmed" for f in findings))
        text = json.dumps(report)
        for secret in ("alice-demo-pass", "bob-demo-pass", "BOB-PRIVATE-MARKER"):
            self.assertNotIn(secret, text)

    def test_sample_report_fixed_has_no_findings(self):
        self.assertEqual(sample_report("fixed")["findings"], [])


if __name__ == "__main__":
    unittest.main()
