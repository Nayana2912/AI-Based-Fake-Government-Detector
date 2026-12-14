import html
import io
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from urllib.parse import unquote

import qrcode
from fastapi.testclient import TestClient

import main
from modules import content_extractor, domain_verifier, history, language_support, qr_scanner, trap_detector, whatsapp_share
from modules.risk_score import calculate

client = TestClient(main.app)


def _make_qr_bytes(payloads, fmt="PNG"):
    """Create an in-memory PNG or JPEG containing one or more QR codes."""
    if isinstance(payloads, str):
        img = qrcode.make(payloads).convert("RGB")
    else:
        qr_imgs = [qrcode.make(p).convert("RGB") for p in payloads]
        width = sum(im.width for im in qr_imgs) + 40 * (len(qr_imgs) + 1)
        height = max(im.height for im in qr_imgs) + 80
        from PIL import Image
        img = Image.new("RGB", (width, height), "white")
        x = 40
        for im in qr_imgs:
            img.paste(im, (x, 40))
            x += im.width + 40
    buf = io.BytesIO()
    img.save(buf, format=fmt)
    return buf.getvalue()


class UpgradeFeatureTests(unittest.TestCase):
    def setUp(self):
        self._orig_db = history.DB
        self._tmpdir = tempfile.TemporaryDirectory()
        history.DB = Path(self._tmpdir.name) / "test_upgrade.db"

    def tearDown(self):
        history.DB = self._orig_db
        self._tmpdir.cleanup()

    def test_1_2_homepage_and_about_load(self):
        for code in language_support.LANGUAGES:
            t = language_support.get_text(code)
            home = client.get(f"/?lang={code}")
            self.assertEqual(home.status_code, 200)
            home_text = html.unescape(home.text)
            self.assertIn(t["title"], home_text)
            self.assertIn(t["qr_heading"], home_text)
            about = client.get(f"/about?lang={code}")
            self.assertEqual(about.status_code, 200)
            about_text = html.unescape(about.text)
            self.assertIn(t["about_title"], about_text)
            self.assertIn(t["about_limits_1"], about_text)

    def test_3_4_normal_and_suspicious_url_scanning(self):
        ok_resp = client.post("/scan", data={"url": "https://example.com/info", "content": "Read guidelines."})
        self.assertEqual(ok_resp.status_code, 200)
        self.assertIn("UNABLE TO VERIFY", ok_resp.text)

        bad_resp = client.post(
            "/scan",
            data={
                "url": "http://free-money-yojana.example/claim",
                "content": "Pay registration fee immediately and share your OTP.",
            },
        )
        self.assertEqual(bad_resp.status_code, 200)
        self.assertIn("LIKELY SUSPICIOUS", bad_resp.text)
        self.assertNotIn("Open Official Website", bad_resp.text)

    def test_5_official_domain_verification(self):
        for official in [
            "https://india.gov.in",
            "https://myscheme.gov.in/schemes",
            "https://pmkisan.gov.in/",
            "https://sevasindhu.karnataka.gov.in/SevaPlus",
        ]:
            res = main.scan_website(official, "")
            self.assertTrue(res["domain_verified"], official)
            self.assertEqual(res["result_category"], "verified_official", official)
            self.assertTrue(res["open_allowed"], official)
            resp = client.post("/scan", data={"url": official, "switch": "1"})
            self.assertEqual(resp.status_code, 200)
            self.assertIn("VERIFIED OFFICIAL DOMAIN", resp.text)
            self.assertIn("Open Official Website", resp.text)
            self.assertIn("does not guarantee", resp.text)

    def test_6_lookalike_and_invalid_allowlist_domains_rejected(self):
        for fake in [
            "https://india.gov.in.fake.example/apply",
            "https://fake-india.gov.in/login",
            "https://myscheme-gov.example/offer",
            "https://pmkisan.gov.in@evil.example/",
            "https://xn--india-test.gov.in/",
            "https://government-scheme-india.example/",
        ]:
            info = domain_verifier.verify_domain(fake)
            self.assertFalse(info["verified"], fake)
            res = main.scan_website(fake, "")
            self.assertNotEqual(res["result_category"], "verified_official", fake)
            self.assertFalse(res["open_allowed"], fake)

        # Allowlist validator rejects bad entries
        allowlist = {}
        self.assertFalse(domain_verifier.add_verified_domain(allowlist, "http://india.gov.in"))
        self.assertFalse(domain_verifier.add_verified_domain(allowlist, "*.gov.in"))
        self.assertFalse(domain_verifier.add_verified_domain(allowlist, "evil.example"))
        self.assertFalse(domain_verifier.add_verified_domain(allowlist, "127.0.0.1"))
        self.assertTrue(domain_verifier.add_verified_domain(allowlist, "INDIa.GOV.IN."))
        self.assertIn("india.gov.in", allowlist)

    def test_7_legitimate_subdomain_matching(self):
        info = domain_verifier.verify_domain("https://services.india.gov.in/service/list")
        self.assertTrue(info["verified"])
        self.assertEqual(info["verified_domain"], "india.gov.in")
        self.assertEqual(info["match_type"], "subdomain")

        sub_info = domain_verifier.verify_domain("https://portal.sevasindhu.karnataka.gov.in/home")
        self.assertTrue(sub_info["verified"])
        self.assertEqual(sub_info["verified_domain"], "sevasindhu.karnataka.gov.in")

    def test_8_low_risk_https_ml_never_auto_official(self):
        res = main.scan_website("https://education-department.gov.example/about", "Read the guidelines carefully.")
        self.assertEqual(res["level"], "low")
        self.assertTrue(res["https"])
        self.assertFalse(res["domain_verified"])
        self.assertEqual(res["result_category"], "unable_to_verify")
        self.assertFalse(res["open_allowed"])

        resp = client.post(
            "/scan",
            data={"url": "https://education-department.gov.example/about", "content": "Read the guidelines carefully."},
        )
        self.assertIn("UNABLE TO VERIFY", resp.text)
        self.assertNotIn("Open Official Website", resp.text)

        # HTTP on an official domain still disables Open Official Website for safety
        http_res = main.scan_website("http://india.gov.in", "")
        self.assertTrue(http_res["domain_verified"])
        self.assertFalse(http_res["open_allowed"])

    def test_9_10_payment_otp_pin_and_form_trap_detection(self):
        sample = (
            "Pay registration fee and processing fee or advance payment via UPI ID scam@upi. "
            "Urgent payment required! Enter bank account number, debit card CVV, Aadhaar number, "
            "guaranteed free money and claim your reward as lucky winner."
        )
        traps = trap_detector.detect_traps(sample)
        for expected in [
            "trap_reg_fee",
            "trap_proc_fee",
            "trap_advance_pay",
            "trap_upi",
            "trap_bank",
            "trap_card",
            "trap_sensitive_pii",
            "trap_free_money",
            "trap_fake_reward",
            "trap_urgent_pay",
        ]:
            self.assertIn(expected, traps)

        cred_traps = trap_detector.detect_traps(
            "Enter OTP, provide ATM PIN and enter your bank password immediately.",
            form_labels=["Enter OTP", "ATM PIN", "password field"],
        )
        self.assertEqual(cred_traps.count("trap_otp"), 1)  # no duplicate counting
        self.assertEqual(cred_traps.count("trap_pin"), 1)
        self.assertIn("trap_password", cred_traps)

        # Safety advice is not falsely flagged
        self.assertEqual(trap_detector.detect_traps("Never share your OTP. Do not pay any fee."), [])

    def test_11_risk_score_includes_content_warnings_without_duplication(self):
        base = main.scan_website("https://scheme-check.example/form", "")
        with_traps = main.scan_website(
            "https://scheme-check.example/form",
            "Pay via UPI ID fraud@upi and enter OTP and ATM PIN immediately.",
        )
        self.assertGreater(with_traps["score"], base["score"])
        self.assertGreater(with_traps["parts"]["traps"], 0)
        self.assertEqual(with_traps["result_category"], "likely_suspicious")

        # Duplicate occurrences of OTP / UPI in text and form labels still yield single trap entries
        score_one, _, _ = calculate([], [], 0, True, (), ["trap_otp"])
        score_two, _, _ = calculate([], [], 0, True, (), ["trap_otp", "trap_upi"])
        self.assertGreater(score_two, score_one)

    def test_12_13_14_whatsapp_warning_and_kannada_and_copy(self):
        susp_resp = client.post(
            "/scan",
            data={
                "url": "http://free-money-yojana.example/claim",
                "content": "Pay registration fee via UPI and share OTP.",
                "lang": "en",
            },
        )
        self.assertEqual(susp_resp.status_code, 200)
        self.assertIn("Share Warning on WhatsApp", susp_resp.text)
        self.assertIn("Copy Warning", susp_resp.text)
        self.assertIn("https://wa.me/?text=", susp_resp.text)
        self.assertIn("CAUTION", susp_resp.text)

        unver_res = main.scan_website("https://education-department.gov.example/about", "Read guidelines.")
        t_en = language_support.get_text("en")
        msg_en = whatsapp_share.build_whatsapp_message(unver_res, "en", t_en)
        self.assertIn("Could Not Be Verified", msg_en)
        self.assertIn("https://education-department.gov.example/about", msg_en)
        wa_url = whatsapp_share.whatsapp_share_url(msg_en)
        self.assertTrue(wa_url.startswith("https://wa.me/?text="))
        self.assertIn("Could%20Not%20Be%20Verified", wa_url)
        self.assertEqual(unquote(wa_url.split("text=", 1)[1]), msg_en)

        # Kannada WhatsApp warning generation
        kn_resp = client.post(
            "/scan",
            data={
                "url": "http://free-money-yojana.example/claim",
                "content": "Pay registration fee via UPI and share OTP.",
                "lang": "kn",
            },
        )
        self.assertEqual(kn_resp.status_code, 200)
        t_kn = language_support.get_text("kn")
        self.assertIn(t_kn["wa_share_btn"], kn_resp.text)
        self.assertIn(t_kn["wa_copy_btn"], kn_resp.text)
        self.assertIn("ಎಚ್ಚರಿಕೆ", kn_resp.text)

    def test_15_16_17_18_19_qr_code_scanner_and_safety(self):
        # 15. Single QR extraction (PNG and JPEG)
        png_bytes = _make_qr_bytes("https://pmkisan.gov.in/beneficiary", fmt="PNG")
        res_png = client.post("/qr-scan", data={"lang": "en"}, files={"qr_image": ("qr.png", png_bytes, "image/png")})
        self.assertEqual(res_png.status_code, 200)
        self.assertIn("https://pmkisan.gov.in/beneficiary", res_png.text)
        self.assertIn("Scan Extracted URL", res_png.text)

        jpg_bytes = _make_qr_bytes("https://example.org/scheme", fmt="JPEG")
        res_jpg = client.post("/qr-scan", data={"lang": "en"}, files={"qr_image": ("photo.jpg", jpg_bytes, "image/jpeg")})
        self.assertEqual(res_jpg.status_code, 200)
        self.assertIn("https://example.org/scheme", res_jpg.text)

        # Multiple QR codes in one screenshot
        multi_bytes = _make_qr_bytes(["https://india.gov.in/portal", "http://free-money.example/claim"], fmt="PNG")
        res_multi = client.post(
            "/qr-scan", data={"lang": "en"}, files={"qr_image": ("multi.png", multi_bytes, "image/png")}
        )
        self.assertEqual(res_multi.status_code, 200)
        self.assertIn("https://india.gov.in/portal", res_multi.text)
        self.assertIn("http://free-money.example/claim", res_multi.text)

        # 16. Invalid image upload rejected (spoofed extension, wrong extension, corrupted)
        bad1 = client.post("/qr-scan", files={"qr_image": ("evil.png", b"not actually a png", "image/png")})
        self.assertEqual(bad1.status_code, 400)
        bad2 = client.post("/qr-scan", files={"qr_image": ("script.html", b"<script>alert(1)</script>", "text/html")})
        self.assertEqual(bad2.status_code, 400)

        # 17. Oversized upload (> 5 MB) rejected
        oversized = b"\x89PNG\r\n\x1a\n" + (b"0" * (qr_scanner.MAX_UPLOAD_BYTES + 100))
        bad3 = client.post("/qr-scan", files={"qr_image": ("big.png", oversized, "image/png")})
        self.assertEqual(bad3.status_code, 400)
        self.assertIn("5 MB", bad3.text)

        # 18. Unsafe QR payloads (localhost, javascript:) do NOT get Scan Extracted URL button
        unsafe_qr = _make_qr_bytes("http://127.0.0.1:8000/admin", fmt="PNG")
        res_unsafe = client.post("/qr-scan", files={"qr_image": ("local.png", unsafe_qr, "image/png")})
        self.assertEqual(res_unsafe.status_code, 200)
        self.assertNotIn("Scan Extracted URL", res_unsafe.text)

        # Extracting QR does not add to scan history until user clicks Scan Extracted URL
        self.assertEqual(history.recent(), [])

        # 19. Extracted QR URL passes through normal scanner and records source='qr'
        scan_qr = client.post(
            "/scan",
            data={"url": "https://pmkisan.gov.in/beneficiary", "scan_source": "qr", "lang": "en"},
        )
        self.assertEqual(scan_qr.status_code, 200)
        self.assertIn("VERIFIED OFFICIAL DOMAIN", scan_qr.text)
        entries = history.recent_entries()
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["source"], "qr")

    def test_20_21_22_history_migration_view_result_and_clear(self):
        # Create a legacy pre-migration SQLite DB with old 5-column schema and an existing row
        with closing(sqlite3.connect(history.DB)) as con, con:
            con.execute(
                "CREATE TABLE scans(time TEXT DEFAULT (datetime('now','localtime')),"
                "url TEXT, score INTEGER, level TEXT, verdict TEXT)"
            )
            con.execute(
                "INSERT INTO scans(time, url, score, level, verdict) VALUES(?,?,?,?,?)",
                ("2026-01-01 10:00:00", "https://india.gov.in", 0, "low", "v_unknown"),
            )

        # Old row must remain accessible and View Result must work
        hist_page = client.get("/history")
        self.assertEqual(hist_page.status_code, 200)
        self.assertIn("https://india.gov.in", hist_page.text)
        self.assertIn("View Result", hist_page.text)

        entries = history.recent_entries()
        self.assertEqual(len(entries), 1)
        legacy_view = client.get(f"/history/{entries[0]['id']}?lang=en")
        self.assertEqual(legacy_view.status_code, 200)
        self.assertIn("VERIFIED OFFICIAL DOMAIN", legacy_view.text)

        # Save a new scan and view it in Kannada
        client.post(
            "/scan",
            data={"url": "http://claim-reward-gov.example/apply", "content": "Enter ATM PIN and pay fee."},
        )
        entries = history.recent_entries()
        self.assertEqual(len(entries), 2)
        view_kn = client.get(f"/history/{entries[0]['id']}?lang=kn")
        self.assertEqual(view_kn.status_code, 200)
        self.assertIn(language_support.get_text("kn")["cat_likely_suspicious"], view_kn.text)

        # Non-existent history ID returns 404 gracefully without Python traceback
        missing = client.get("/history/999999")
        self.assertEqual(missing.status_code, 404)
        self.assertIn("Scan record not found", missing.text)

        # Clear history
        cleared = client.post("/history/clear", follow_redirects=False)
        self.assertEqual(cleared.status_code, 303)
        self.assertEqual(history.recent_entries(), [])

    def test_23_passive_html_form_label_extraction(self):
        class Reply:
            def __init__(self, body):
                self.status = 200
                self.headers = {"Content-Type": "text/html"}
                self.chunks = [body, b""]

            def getheader(self, name, default=""):
                return self.headers.get(name, default)

            def read1(self, size):
                return self.chunks.pop(0)

            def close(self):
                pass

        html_body = (
            b"<title>Scheme Portal</title><script>evil()</script>"
            b"<form><label>Verify now</label>"
            b"<input type='text' placeholder='Enter OTP'>"
            b"<input type='password' aria-label='ATM PIN'>"
            b"<input type='submit' value='Pay via UPI'></form>"
        )
        public = [(2, 1, 6, "", ("93.184.216.34", 443))]
        ok = Reply(html_body)
        with patch("socket.getaddrinfo", return_value=public), patch.object(
            content_extractor, "_request", return_value=(ok, ok)
        ):
            res = main.scan_website("https://scheme-form.example/apply", "", fetch=True)
        self.assertTrue(res["fetched"])
        self.assertGreater(res["form_labels_count"], 0)
        self.assertIn("trap_otp", res["traps"])
        self.assertIn("trap_pin", res["traps"])
        self.assertIn("trap_password", res["traps"])
        self.assertIn("trap_upi", res["traps"])
        self.assertEqual(res["result_category"], "likely_suspicious")


if __name__ == "__main__":
    unittest.main()
