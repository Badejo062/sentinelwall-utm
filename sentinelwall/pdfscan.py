"""Malicious-PDF structure analysis (the pdfid method).

Didier Stevens' pdfid/pdf-parser approach: a PDF that *does* something
announces it with dictionary keys. We count and locate them:

    /JS, /JavaScript   embedded script            -> high risk
    /OpenAction, /AA   runs automatically on open -> high risk
    /Launch            asks reader to run a program -> high risk
                       (the mechanism behind "open this PDF to connect
                       support" screen-share lures)
    /EmbeddedFile      a file carried inside      -> extract + scan
    /RichMedia, /XFA, /JBIG2Decode  legacy/exploit surface -> medium

HONEST BLIND SPOT (also stated in the console): keyword counting on the
raw file is blind to content compressed inside /ObjStm object streams.
This module therefore ALSO decompresses every FlateDecode stream in the
file (zlib) and re-scans the decompressed bytes, which recovers most
hidden keys. Object streams whose contents still cannot be recovered
are reported as an explicit "uninspected object stream" evidence line —
never silently treated as clean. A clean structure score is reported as
"no active content found", never "proven safe": the hash and ClamAV
layers decide the rest.
"""

from __future__ import annotations

import re
import zlib
from dataclasses import dataclass, field

HIGH_KEYS = ["/JS", "/JavaScript", "/OpenAction", "/AA", "/Launch"]
MEDIUM_KEYS = ["/RichMedia", "/XFA", "/JBIG2Decode"]
ALL_KEYS = HIGH_KEYS + MEDIUM_KEYS + ["/EmbeddedFile"]

KEY_WEIGHTS = {
    "/Launch": 40,
    "/OpenAction": 30,
    "/AA": 25,
    "/JS": 30,
    "/JavaScript": 30,
    "/EmbeddedFile": 20,
    "/RichMedia": 10,
    "/XFA": 10,
    "/JBIG2Decode": 10,
}

# Classic malicious pairing bonus: auto-run + script together.
COMBO_BONUS = 20

VERDICT_THRESHOLD = 50  # score >= threshold -> quarantine


@dataclass
class PdfReport:
    is_pdf: bool
    counts: dict[str, int] = field(default_factory=dict)
    score: int = 0
    verdict: str = "clean"        # clean | suspicious | malicious-pattern
    evidence: list[str] = field(default_factory=list)
    streams_decompressed: int = 0
    object_streams_uninspected: int = 0
    embedded_payloads: list[bytes] = field(default_factory=list)

    def summary(self) -> str:
        if not self.is_pdf:
            return "Not a PDF file."
        if self.verdict == "clean":
            return ("No active content found in this PDF's structure. "
                    "That is not proof it is safe — the hash and "
                    "antivirus layers also ran.")
        return ("This PDF contains active content that can act when the "
                "file is opened. Details in the evidence lines.")


def _count_keys(blob: bytes) -> dict[str, int]:
    counts: dict[str, int] = {}
    for key in ALL_KEYS:
        # Match the key as a PDF name token (followed by delimiter).
        pattern = re.escape(key.encode()) + rb"(?=[\s/<>\[\](){}%])"
        counts[key] = len(re.findall(pattern, blob))
    return counts


def _decompress_streams(data: bytes) -> tuple[list[bytes], int]:
    """Extract and zlib-decompress every stream...endstream block.
    Returns (decompressed_blobs, uninspected_objstm_count)."""
    blobs: list[bytes] = []
    uninspected = 0
    for m in re.finditer(rb"stream\r?\n", data):
        start = m.end()
        end = data.find(b"endstream", start)
        if end == -1:
            continue
        raw = data[start:end]
        if raw.endswith(b"\r\n"):
            raw = raw[:-2]
        elif raw.endswith(b"\n"):
            raw = raw[:-1]
        # Is this stream an object stream? Look back at its dictionary.
        header = data[max(0, m.start() - 400):m.start()]
        try:
            blobs.append(zlib.decompress(raw))
        except zlib.error:
            if b"/ObjStm" in header:
                uninspected += 1
            # Non-Flate streams are counted in the raw pass already.
    return blobs, uninspected


def _extract_embedded(data: bytes, decompressed: list[bytes]) -> list[bytes]:
    """Best-effort extraction of embedded-file streams: streams whose
    dictionary carries /Type /EmbeddedFile (or an /EF reference nearby).
    Payloads are returned for separate hash/AV scanning."""
    payloads: list[bytes] = []
    for m in re.finditer(rb"stream\r?\n", data):
        header = data[max(0, m.start() - 400):m.start()]
        if b"/EmbeddedFile" not in header:
            continue
        start = m.end()
        end = data.find(b"endstream", start)
        if end == -1:
            continue
        raw = data[start:end].rstrip(b"\r\n")
        try:
            payloads.append(zlib.decompress(raw))
        except zlib.error:
            payloads.append(raw)
    return payloads


def analyze_pdf(data: bytes) -> PdfReport:
    if not data.startswith(b"%PDF"):
        return PdfReport(is_pdf=False)
    counts = _count_keys(data)
    decompressed, uninspected = _decompress_streams(data)
    for blob in decompressed:
        inner = _count_keys(blob)
        for key, n in inner.items():
            counts[key] = counts.get(key, 0) + n
    payloads = _extract_embedded(data, decompressed)

    score = sum(KEY_WEIGHTS[k] * min(n, 3) for k, n in counts.items())
    evidence: list[str] = []
    plain = {
        "/Launch": "tries to run an external program when opened (/Launch)",
        "/OpenAction": "runs automatically when the file is opened (/OpenAction)",
        "/AA": "carries additional actions that run automatically (/AA)",
        "/JS": "contains embedded JavaScript (/JS)",
        "/JavaScript": "contains embedded JavaScript (/JavaScript)",
        "/EmbeddedFile": "carries a file hidden inside it (/EmbeddedFile)",
        "/RichMedia": "uses legacy rich-media content (/RichMedia)",
        "/XFA": "uses XFA forms, a legacy exploit surface (/XFA)",
        "/JBIG2Decode": "uses JBIG2 image decoding, a known exploit surface (/JBIG2Decode)",
    }
    for key in ALL_KEYS:
        if counts.get(key):
            evidence.append(f"This PDF {plain[key]} — found {counts[key]}×.")
    if (counts.get("/OpenAction") or counts.get("/AA")) and (
            counts.get("/JS") or counts.get("/JavaScript")):
        score += COMBO_BONUS
        evidence.append(
            "Auto-run + script together: the standard malicious-PDF "
            "pattern (runs code by itself when opened).")
    if uninspected:
        evidence.append(
            f"{uninspected} compressed object stream(s) could not be "
            "inspected — structure analysis has a blind spot there "
            "(/ObjStm), so this file is treated with extra caution.")
        score += 10 * uninspected
    if payloads:
        evidence.append(
            f"{len(payloads)} embedded payload(s) extracted for "
            "separate scanning.")

    verdict = "clean"
    if score >= VERDICT_THRESHOLD:
        verdict = "malicious-pattern"
    elif score > 0:
        verdict = "suspicious"
    return PdfReport(
        is_pdf=True, counts=counts, score=score, verdict=verdict,
        evidence=evidence, streams_decompressed=len(decompressed),
        object_streams_uninspected=uninspected,
        embedded_payloads=payloads)
