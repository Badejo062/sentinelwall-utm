"""File hashing + known-bad hash verdicts (MalwareBazaar layer)."""

from __future__ import annotations

import hashlib
from pathlib import Path


def sha256_file(path: Path, chunk: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            block = fh.read(chunk)
            if not block:
                break
            h.update(block)
    return h.hexdigest()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class HashChecker:
    def __init__(self, known_bad: set[str]):
        self.known_bad = {h.lower() for h in known_bad}

    def is_known_bad(self, digest: str) -> bool:
        return digest.lower() in self.known_bad

    def check_file(self, path: Path) -> tuple[str, bool]:
        digest = sha256_file(path)
        return digest, self.is_known_bad(digest)
