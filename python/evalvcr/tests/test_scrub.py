# python/evalvcr/tests/test_scrub.py
# language: Python >= 3.10 | unittest suite for 7-step ASCII scrubber

from __future__ import annotations

import sys
import unittest
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from evalvcr.scrub import (  # noqa: E402
    REDACTED_PII,
    REDACTED_SECRET,
    passes_luhn,
    scrub_cassette,
    scrub_headers,
    scrub_text,
    scrub_text_detailed,
    scrub_value,
)


class TestScrub(unittest.TestCase):
    def test_luhn_check(self) -> None:
        self.assertTrue(passes_luhn("4111111111111111"))
        self.assertFalse(passes_luhn("4111111111111112"))
        self.assertFalse(passes_luhn("12345"))

    def test_seven_step_text_scrubbing(self) -> None:
        pem = (
            "-----BEGIN RSA " + "PRIVATE KEY-----\n"
            + "abc123\n"
            + "-----END RSA " + "PRIVATE KEY-----"
        )
        self.assertEqual(scrub_text(pem), REDACTED_SECRET)

        db_scheme = "postgres://"
        db_creds = "testuser" + ":" + "testpass@"
        db_host = "db.internal:5432/app"
        self.assertEqual(
            scrub_text(db_scheme + db_creds + db_host),
            f"{db_scheme}testuser:{REDACTED_SECRET}@{db_host}",
        )

        tokens = " ".join(
            [
                "Bearer " + "abcdefghijklmnop1234",
                "sk-" + "ant-" + "1234567890abcdef",
                "sk-" + "1234567890abcdef",
                "ghp_" + "1234567890abcdefghij",
                "github_pat_" + "1234567890abcdefghij",
                "AKIA" + "IOSFODNN7EXAMPLE",
                "AIza" + "SyDaGmWKa4JsXZ-HjGw7ISLn_3namXJhe45",
            ]
        )
        scrubbed_tokens = scrub_text(tokens)
        self.assertEqual(scrubbed_tokens.count(REDACTED_SECRET), 7)

        self.assertEqual(scrub_text("SSN 123-45-6789"), f"SSN {REDACTED_PII}")
        self.assertEqual(
            scrub_text("Card 4111-1111-1111-1111 invalid 4111-1111-1111-1112"),
            f"Card {REDACTED_PII} invalid 4111-1111-1111-1112",
        )
        self.assertEqual(scrub_text("Mail alice@example.com"), f"Mail {REDACTED_PII}")

    def test_headers_and_nested_value(self) -> None:
        headers = scrub_headers(
            {
                "Authorization": "Bearer " + "abcdefghijklmnopqrstuvwxyz",
                "X-Api-Key": "dummy-header-val",
                "X-Custom": "contact bob@example.com",
            }
        )
        assert headers is not None
        self.assertEqual(headers["Authorization"], REDACTED_SECRET)
        self.assertEqual(headers["X-Api-Key"], REDACTED_SECRET)
        self.assertEqual(headers["X-Custom"], f"contact {REDACTED_PII}")

        db_item = "postgres://" + "u:" + "p@" + "host/db"
        payload = {
            "headers": {"Cookie": "session=xyz", "X-Note": "sk-" + "1234567890abcdef"},
            "items": [db_item, "ok"],
        }
        cleaned = scrub_value(payload)
        self.assertEqual(cleaned["headers"]["Cookie"], REDACTED_SECRET)
        self.assertEqual(cleaned["headers"]["X-Note"], REDACTED_SECRET)
        self.assertEqual(cleaned["items"][0], f"postgres://u:{REDACTED_SECRET}@host/db")
        self.assertEqual(cleaned["items"][1], "ok")

    def test_scrub_cassette_accumulates_metadata(self) -> None:
        cassette = {
            "schemaVersion": "evalvcr.cassette.v1",
            "id": "c1",
            "name": "demo",
            "createdAt": "2026-01-01T00:00:00.000Z",
            "updatedAt": "2026-01-01T00:00:00.000Z",
            "runtime": {"language": "python", "sdkVersion": "0.1.0"},
            "scrubbing": {"enabled": True, "redactedCount": 0, "rulesApplied": []},
            "interactions": [
                {
                    "seq": 0,
                    "kind": "http.fetch",
                    "provider": "http",
                    "fingerprint": "0" * 64,
                    "timestamp": "2026-01-01T00:00:00.000Z",
                    "durationMs": 1.0,
                    "request": {
                        "target": "https://api.example.com",
                        "headers": {"Authorization": "Bearer " + "secret_token_value_1234"},
                    },
                    "response": {"status": 200, "body": "user@example.com"},
                }
            ],
        }
        res = scrub_cassette(cassette)
        self.assertEqual(res["scrubbing"]["redactedCount"], 2)
        self.assertIn("sensitive-header", res["scrubbing"]["rulesApplied"])
        self.assertIn("email-address", res["scrubbing"]["rulesApplied"])
        self.assertEqual(
            res["interactions"][0]["request"]["headers"]["Authorization"],
            REDACTED_SECRET,
        )
        self.assertEqual(res["interactions"][0]["response"]["body"], REDACTED_PII)

    def test_ascii_only_digits_do_not_match_unicode_digits(self) -> None:
        text = "SSN \u0661\u0662\u0663-\u0664\u0665-\u0666\u0667\u0668\u0669"
        res = scrub_text_detailed(text)
        self.assertEqual(res.redacted_count, 0)
        self.assertEqual(res.text, text)


class TestEmptySensitive(unittest.TestCase):
    def test_empty_sensitive_string_is_not_counted(self) -> None:
        from evalvcr.scrub import scrub_value_detailed

        res = scrub_value_detailed({"api_key": ""})
        self.assertEqual(res.redacted_count, 0)
        self.assertEqual(res.value["api_key"], "")


class TestScrubRegression(unittest.TestCase):
    def test_markers_adjacent_emails_and_long_token_are_idempotent(self) -> None:
        token = "AIza" + "a" * 50
        values = [
            "https://[REDACTED:PII]:password@example.com",
            "https://user:[REDACTED:PII]@example.com",
            "first@example.comsecond@example.org",
            token,
            "https://u:password@example.com/?token=" + token,
        ]
        for value in values:
            with self.subTest(value=value):
                result = scrub_text(value)
                self.assertEqual(scrub_text(result), result)
                self.assertNotIn("password@", result)
                self.assertNotIn(token, result)
        self.assertNotIn("second@example.org", scrub_text(values[2]))


if __name__ == "__main__":
    unittest.main()
