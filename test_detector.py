
"""Automated regression tests for all 14 AI SOC detection rules."""

import tempfile
import unittest
from pathlib import Path

import pandas as pd

from detector import detect_threats


class DetectorRuleTests(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name)

        self.login_file = self.root / "logs.csv"
        self.website_file = self.root / "website_logs.csv"

    def tearDown(self):
        self.temp_dir.cleanup()

    def run_detector(self, login_rows=None, website_rows=None):

        login_rows = login_rows or []
        website_rows = website_rows or []

        pd.DataFrame(
            login_rows,
            columns=["time", "username", "ip", "status"]
        ).to_csv(self.login_file, index=False)

        pd.DataFrame(
            website_rows,
            columns=["time", "ip", "method", "path"]
        ).to_csv(self.website_file, index=False)

        return detect_threats(
            str(self.login_file),
            str(self.website_file)
        )

    def assert_alert(self, result, expected):

        alerts = result.get(
            "Alert",
            pd.Series(dtype=str)
        ).tolist()

        self.assertIn(expected, alerts)

    # RULE 1

    def test_rule_01_brute_force(self):

        rows = [
            (f"10:{i:02d}", "alice", "10.0.0.1", "failed")
            for i in range(5)
        ]

        self.assert_alert(
            self.run_detector(rows),
            "Possible Brute Force Attack"
        )

    # RULE 2

    def test_rule_02_success_after_failures(self):

        rows = [
            (f"10:{i:02d}", "alice", "10.0.0.2", "failed")
            for i in range(3)
        ]

        rows.append(
            ("10:03", "alice", "10.0.0.2", "success")
        )

        self.assert_alert(
            self.run_detector(rows),
            "Successful Login After Multiple Failed Attempts"
        )

    # RULE 3

    def test_rule_03_suspicious_ip(self):

        rows = [
            ("10:00", "alice", "203.0.113.10", "failed")
        ]

        self.assert_alert(
            self.run_detector(rows),
            "Activity From Suspicious IP"
        )

    # RULE 4

    def test_rule_04_multiple_accounts_one_ip(self):

        rows = [
            (f"10:0{i}", f"user{i}", "10.0.0.4", "failed")
            for i in range(3)
        ]

        self.assert_alert(
            self.run_detector(rows),
            "Multiple Accounts Attacked From One IP"
        )

    # RULE 5

    def test_rule_05_unusual_login_time(self):

        rows = [
            ("03:15", "alice", "10.0.0.5", "success")
        ]

        self.assert_alert(
            self.run_detector(rows),
            "Suspicious Login During Unusual Hours"
        )

    # RULE 6

    def test_rule_06_unusual_frequency(self):

        rows = [
            (f"14:{i*2:02d}", "alice", "10.0.0.6", "success")
            for i in range(5)
        ]

        self.assert_alert(
            self.run_detector(rows),
            "Unusual Login Frequency Detected"
        )

    # RULE 7

    def test_rule_07_multiple_ips_one_user(self):

        rows = [
            (f"12:0{i}", "alice", f"10.0.0.{i}", "success")
            for i in range(1, 4)
        ]

        self.assert_alert(
            self.run_detector(rows),
            "Multiple IPs Used By One User"
        )

    # RULE 8

    def test_rule_08_successful_logins_multiple_ips(self):

        rows = [
            (f"12:0{i}", "alice", f"10.0.1.{i}", "success")
            for i in range(1, 3)
        ]

        self.assert_alert(
            self.run_detector(rows),
            "Successful Logins From Multiple IPs"
        )

    # RULE 9

    def test_rule_09_password_spraying(self):

        names = ["u1", "u2", "u3", "u1", "u2"]

        rows = [
            (f"13:0{i}", name, "10.0.0.9", "failed")
            for i, name in enumerate(names)
        ]

        self.assert_alert(
            self.run_detector(rows),
            "Possible Password Spraying Attack"
        )

    # RULE 10

    def test_rule_10_repeated_failed_account(self):

        rows = [
            (f"13:{i:02d}", "alice", "10.0.0.10", "failed")
            for i in range(5)
        ]

        self.assert_alert(
            self.run_detector(rows),
            "Repeated Failed Logins For One Account"
        )

    # RULE 11

    def test_rule_11_sql_injection(self):

        website = [
            (
                "11:00",
                "10.0.0.11",
                "GET",
                "/?q=UNION SELECT name FROM users"
            )
        ]

        self.assert_alert(
            self.run_detector(website_rows=website),
            "Possible SQL Injection Attack"
        )

    # RULE 12

    def test_rule_12_xss(self):

        website = [
            (
                "11:00",
                "10.0.0.12",
                "GET",
                "/?q=<script>alert(1)</script>"
            )
        ]

        self.assert_alert(
            self.run_detector(website_rows=website),
            "Possible Cross-Site Scripting (XSS) Attack"
        )

    # RULE 13

    def test_rule_13_directory_traversal(self):

        website = [
            (
                "11:00",
                "10.0.0.13",
                "GET",
                "/../../etc/passwd"
            )
        ]

        self.assert_alert(
            self.run_detector(website_rows=website),
            "Possible Directory Traversal Attack"
        )

    # RULE 14

    def test_rule_14_suspicious_http_request_and_empty_path(self):

        website = [
            ("11:00", "10.0.0.14", "TRACE", "")
        ]

        result = self.run_detector(
            website_rows=website
        )

        self.assert_alert(
            result,
            "Suspicious HTTP Method Detected"
        )

        request = result.loc[
            result["Alert"] == "Suspicious HTTP Method Detected",
            "Request"
        ].iloc[0]

        self.assertEqual(request, "TRACE")
        self.assertNotIn("nan", request.lower())

    # ADDITIONAL TEST 15

    def test_incomplete_website_rows_are_ignored(self):

        website = [
            ("11:00", "203.0.113.50", "", "")
        ]

        result = self.run_detector(
            website_rows=website
        )

        self.assertTrue(result.empty)

    # ADDITIONAL TEST 16

    def test_missing_website_file_is_allowed(self):

        pd.DataFrame(
            [],
            columns=["time", "username", "ip", "status"]
        ).to_csv(self.login_file, index=False)

        result = detect_threats(
            str(self.login_file),
            str(self.root / "missing.csv")
        )

        self.assertTrue(result.empty)

    # ADDITIONAL TEST 17

    def test_missing_required_login_column_fails_clearly(self):

        pd.DataFrame([
            {
                "username": "alice",
                "ip": "10.0.0.1",
                "status": "success"
            }
        ]).to_csv(self.login_file, index=False)

        with self.assertRaisesRegex(
            ValueError,
            "missing required columns: time"
        ):

            detect_threats(
                str(self.login_file),
                str(self.website_file)
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
