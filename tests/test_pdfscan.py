"""Tests for the PDF structure analyzer (SWL-102 evidence)."""

import sys
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from sentinelwall.pdfscan import analyze_pdf  # noqa: E402

BENIGN_PDF = (
    b"%PDF-1.4\n"
    b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
    b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
    b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
    b"/Contents 4 0 R >> endobj\n"
    b"4 0 obj << /Length 44 >> stream\n"
    b"BT /F1 24 Tf 100 700 Td (Quarterly report) Tj ET\n"
    b"endstream endobj\n"
    b"trailer << /Root 1 0 R >>\n%%EOF\n"
)

MALICIOUS_PDF = (
    b"%PDF-1.4\n"
    b"1 0 obj << /Type /Catalog /Pages 2 0 R "
    b"/OpenAction 5 0 R >> endobj\n"
    b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
    b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
    b"/AA << /O 6 0 R >> >> endobj\n"
    b"5 0 obj << /S /JavaScript /JS (app.launchURL('http://evil.example')) "
    b">> endobj\n"
    b"6 0 obj << /S /Launch /F (support-tool.exe) >> endobj\n"
    b"trailer << /Root 1 0 R >>\n%%EOF\n"
)


def _compressed_pdf() -> bytes:
    """A PDF whose /JS + /OpenAction keys exist ONLY inside a
    FlateDecode-compressed stream — raw keyword counting cannot see
    them; the decompression pass must."""
    payload = zlib.compress(
        b"<< /OpenAction << /S /JavaScript /JS (evil) >> >>")
    return (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Contents 4 0 R >> endobj\n"
        b"4 0 obj << /Length " + str(len(payload)).encode() +
        b" /Filter /FlateDecode >> stream\n" + payload + b"\nendstream endobj\n"
        b"trailer << /Root 1 0 R >>\n%%EOF\n"
    )


class TestPdfScan(unittest.TestCase):
    def test_benign_pdf_is_clean(self):
        report = analyze_pdf(BENIGN_PDF)
        self.assertTrue(report.is_pdf)
        self.assertEqual(report.verdict, "clean")
        self.assertEqual(report.score, 0)
        self.assertEqual(report.evidence, [])

    def test_openaction_plus_js_is_malicious_pattern(self):
        report = analyze_pdf(MALICIOUS_PDF)
        self.assertEqual(report.verdict, "malicious-pattern")
        self.assertGreaterEqual(report.score, 50)
        self.assertGreaterEqual(report.counts["/OpenAction"], 1)
        self.assertGreaterEqual(report.counts["/JS"], 1)
        self.assertGreaterEqual(report.counts["/Launch"], 1)
        joined = " ".join(report.evidence)
        self.assertIn("/Launch", joined)

    def test_compressed_stream_keys_are_found(self):
        report = analyze_pdf(_compressed_pdf())
        self.assertGreaterEqual(report.streams_decompressed, 1)
        self.assertGreaterEqual(report.counts["/JS"], 1)
        self.assertEqual(report.verdict, "malicious-pattern")

    def test_non_pdf(self):
        report = analyze_pdf(b"plain text, not a pdf")
        self.assertFalse(report.is_pdf)


if __name__ == "__main__":
    unittest.main()
