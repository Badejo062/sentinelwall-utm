#!/usr/bin/env python3
"""Fetch/refresh the free threat-intel feeds (StevenBlack + URLhaus).

Usage: python3 feeds/update_feeds.py
Honest by design: a feed's status only becomes "current" after a fetch
actually succeeds; failures are printed, never papered over.
The MalwareBazaar hash set needs the owner's free abuse.ch Auth-Key
(build plan §9, decision 2) and is placed at
<data_dir>/feeds/malwarebazaar_hashes.txt when he provides it.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall.config import Config          # noqa: E402
from sentinelwall.feeds import FeedManager       # noqa: E402


def main() -> int:
    fm = FeedManager(Config().feeds_dir)
    ok = True
    for result in fm.fetch_all():
        print(result)
        ok = ok and result.get("ok", False)
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
