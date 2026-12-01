"""Download a release asset, retrying the transient failures GitHub's download redirect produces.

Standard library only, so the unit test runs without the Azure SDKs.
"""

import socket
import time
import urllib.error
import urllib.request

# 618 is what the release CDN answers when the signed redirect it issued has already expired.
TRANSIENT_STATUSES = {429, 618}


def transient(error):
    if isinstance(error, urllib.error.HTTPError):
        return error.code in TRANSIENT_STATUSES or 500 <= error.code < 600
    return isinstance(error, (urllib.error.URLError, socket.timeout, TimeoutError, ConnectionError))


def fetch(url, *, attempts=5, delay=2.0, timeout=120, opener=urllib.request.urlopen, sleep=time.sleep):
    """Return the body of `url`. A permanent error (a 404, say) is raised at once; a transient one
    is retried with a doubling delay, and the last one is raised when the attempts run out."""
    for attempt in range(1, attempts + 1):
        try:
            with opener(url, timeout=timeout) as response:
                return response.read()
        except Exception as error:
            if not transient(error) or attempt == attempts:
                raise
            print(f"retrying {url} after {error!r} (attempt {attempt} of {attempts})")
            sleep(delay * 2 ** (attempt - 1))
