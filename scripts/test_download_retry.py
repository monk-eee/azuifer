import io
import sys
import unittest
import urllib.error
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
import download_retry  # noqa: E402


class Response(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def http_error(code, message):
    return urllib.error.HTTPError("https://example.test/a", code, message, {}, io.BytesIO(b""))


class Opener:
    def __init__(self, *outcomes):
        self.outcomes, self.calls = list(outcomes), 0

    def __call__(self, url, timeout):
        self.calls += 1
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return Response(outcome)


class FetchTests(unittest.TestCase):
    def fetch(self, opener, **options):
        sleeps = []
        body = download_retry.fetch("https://example.test/a", opener=opener, sleep=sleeps.append, **options)
        return body, sleeps

    def test_an_expired_redirect_token_is_retried_with_a_growing_delay(self):
        opener = Opener(http_error(618, "jwt:expired"), http_error(503, "unavailable"), b"archive")
        body, sleeps = self.fetch(opener)
        self.assertEqual((body, opener.calls, sleeps), (b"archive", 3, [2.0, 4.0]))

    def test_a_network_error_and_a_rate_limit_are_retried(self):
        opener = Opener(urllib.error.URLError("reset"), http_error(429, "slow down"), b"ok")
        self.assertEqual(self.fetch(opener)[0], b"ok")

    def test_a_missing_asset_fails_at_once(self):
        opener = Opener(http_error(404, "not found"), b"never read")
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.fetch(opener)
        self.assertEqual((caught.exception.code, opener.calls), (404, 1))

    def test_the_last_transient_error_is_raised_when_attempts_run_out(self):
        opener = Opener(*[http_error(618, "jwt:expired")] * 3)
        with self.assertRaises(urllib.error.HTTPError) as caught:
            self.fetch(opener, attempts=3)
        self.assertEqual((caught.exception.code, opener.calls), (618, 3))


if __name__ == "__main__":
    unittest.main()
