import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
import main
from modules import content_extractor, history, language_support, ml_detection
from modules.url_checker import url_indicators
from modules.content_analysis import analyse_content
from modules.https_checker import uses_https
from modules.keyword_detection import find_keywords
from modules.risk_score import calculate
from modules.url_checker import validate_url

client = TestClient(main.app)
history.DB = history.DB.with_name("test_history.db")

class SafetyTests(unittest.TestCase):
    def test_private_addresses_blocked(self):
        for host in ["localhost", "127.0.0.1", "10.0.0.1", "192.168.1.1", "169.254.169.254", "[::1]", "[::ffff:127.0.0.1]"]:
            with self.assertRaises((ValueError, OSError), msg=host):
                content_extractor.safe_target(f"http://{host}/")

    def test_redirect_to_private_and_extraction(self):
        class Reply:
            def __init__(self, status, headers, body=b""):
                self.status, self.headers, self.chunks = status, headers, [body, b""]
            def getheader(self, name, default=""):
                return self.headers.get(name, default)
            def read1(self, size):
                return self.chunks.pop(0)
            def close(self):
                pass
        public = [(2, 1, 6, "", ("93.184.216.34", 80))]
        private = [(2, 1, 6, "", ("127.0.0.1", 80))]
        redirect = Reply(302, {"Location": "http://inside.example/"})
        with patch("socket.getaddrinfo", side_effect=[public, private]), \
             patch.object(content_extractor, "_request", return_value=(redirect, redirect)) as request:
            self.assertIsNone(content_extractor.extract("http://a.example")[1])
            self.assertEqual(request.call_count, 1)
        ok = Reply(200, {"Content-Type": "text/html"}, b"<title>T</title><script>x</script><p>Pay fee</p>")
        with patch("socket.getaddrinfo", return_value=public), \
             patch.object(content_extractor, "_request", return_value=(ok, ok)):
            self.assertEqual(content_extractor.extract("http://a.example"), ("T", "Pay fee"))

    def test_url_patterns_and_history(self):
        self.assertIn("u_ip", url_indicators("http://8.8.8.8/x"))
        self.assertIn("u_hyphens", url_indicators("http://a-b-c-d.example"))
        history.clear()
        client.post("/scan", data={"url": "https://a.example/p?otp=123"})
        client.post("/scan", data={"url": "https://a.example", "switch": "1"})
        self.assertEqual([row[1] for row in history.recent()], ["https://a.example/p"])
        self.assertIn("a.example/p", client.get("/history?lang=kn").text)
        self.assertEqual(client.post("/history/clear", follow_redirects=False).status_code, 303)
        self.assertEqual(history.recent(), [])

class DetectorTests(unittest.TestCase):
    def test_url_validation(self):
        self.assertTrue(validate_url("https://a.example/x")[0])
        for bad in ["", "abc", "ftp://a.example", "http://", "http://a b.com", "http://a.com:99999", "http://[bad"]:
            self.assertFalse(validate_url(bad)[0], bad)

    def test_detectors(self):
        self.assertIn("free money", find_keywords("http://free-money.example"))
        found = analyse_content("Hurry! Pay a fee of Rs 99 and share your OTP. Guaranteed.")
        self.assertEqual(len(found), 4)
        self.assertEqual(analyse_content("Never share your OTP."), [])
        self.assertFalse(uses_https("http://a.example"))

    def test_score_range(self):
        self.assertEqual(calculate([], [], 0, True)[0], 0)
        self.assertEqual(calculate(list("abcdef"), list("abcd"), 1, False, ["a", "b"])[0], 100)

    def test_demo_cases(self):
        for url, text in [("http://free-scholarship-offer.example/apply-now", "Urgent registration. Pay a fee."),
                          ("http://free-money-yojana.example/claim", "Free money guaranteed, act now"),
                          ("http://instant-subsidy.example/verify", "Instant subsidy. Send your bank details")]:
            self.assertEqual(main.scan_website(url, text)["verdict"], "v_suspicious", url)
        good = main.scan_website("https://education-department.gov.example/about", "Read the scheme guidelines.")
        self.assertEqual((good["level"], good["verdict"]), ("low", "v_none"))
        self.assertEqual(client.post("/scan", data={"url": "not-a-url"}).status_code, 400)

    def test_pages_in_all_languages(self):
        for code in language_support.LANGUAGES:
            t = language_support.get_text(code)
            self.assertIn(t["scan"], client.get(f"/?lang={code}").text)
            self.assertIn(t["scan"], client.post("/", data={"lang": code, "url": "x"}).text)
            reply = client.post("/scan", data={"url": "http://claim-reward.example", "content": "hurry", "lang": code})
            self.assertEqual(reply.status_code, 200)
            self.assertIn(t["again"], reply.text)
            self.assertIn(t["why_urgency"], reply.text)

    def test_missing_model(self):
        with patch.object(ml_detection, "MODEL_PATH", ml_detection.MODEL_PATH.with_name("none.pkl")):
            reply = client.post("/scan", data={"url": "https://a.example"})
        self.assertIn("python train_model.py", reply.text)

    def test_static_and_escaping(self):
        self.assertEqual(client.get("/static/style.css").status_code, 200)
        self.assertEqual(client.get("/static/script.js").status_code, 200)
        reply = client.post("/scan", data={"url": "https://a.example", "content": "</textarea><script>x</script>"})
        self.assertNotIn("<script>x", reply.text)

if __name__ == "__main__":
    unittest.main()
