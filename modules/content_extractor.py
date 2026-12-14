"""SSRF-safe page text extraction. No JavaScript, forms or file downloads."""
import http.client, ipaddress, socket, ssl, time
from html.parser import HTMLParser
from urllib.parse import quote, urljoin, urlsplit

LIMIT = 500_000
NAT64 = ipaddress.ip_network("64:ff9b::/96")

def safe_target(url):
    """Resolve the host and refuse anything that is not a public web address."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or parts.username or parts.password:
        raise ValueError("blocked URL")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    if port not in (80, 443):
        raise ValueError("blocked port")
    addresses = [i[4][0] for i in socket.getaddrinfo(parts.hostname, port, type=socket.SOCK_STREAM)]
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if (not ip.is_global or ip.is_multicast or getattr(ip, "ipv4_mapped", None)
                or getattr(ip, "sixtofour", None) or getattr(ip, "teredo", None)
                or (ip.version == 6 and ip in NAT64)):
            raise ValueError("blocked address")
    return parts, addresses[0], port

class PinnedConnection(http.client.HTTPConnection):
    """Connects to the checked IP, so DNS cannot change between check and request."""
    def __init__(self, host, port, ip, tls):
        super().__init__(host, port, timeout=5)
        self.ip, self.tls = ip, tls

    def connect(self):
        self.sock = socket.create_connection((self.ip, self.port), 5)
        if self.tls:
            self.sock = ssl.create_default_context().wrap_socket(self.sock, server_hostname=self.host)

def _request(parts, ip, port):
    conn = PinnedConnection(parts.hostname, port, ip, parts.scheme == "https")
    path = quote((parts.path or "/") + ("?" + parts.query if parts.query else ""), safe="/?&=%:+,;@-._~!$'()*")
    conn.request("GET", path, headers={"Host": parts.netloc, "Accept-Encoding": "identity",
                                       "User-Agent": "SchemeChecker/1.0"})
    return conn, conn.getresponse()

class Reader(HTMLParser):
    def __init__(self):
        super().__init__()
        self.skip, self.in_title, self.title, self.words, self.form_labels = 0, False, "", [], []

    def handle_starttag(self, tag, attrs):
        self.skip += tag in ("script", "style", "noscript")
        self.in_title = tag == "title" and not self.title
        if not self.skip and tag in ("input", "textarea", "select", "button", "form", "label"):
            attr_map = {k.lower(): (v or "").strip() for k, v in attrs if k}
            for key in ("placeholder", "aria-label", "title"):
                val = attr_map.get(key, "")
                if val and val not in self.form_labels:
                    self.form_labels.append(val)
            input_type = attr_map.get("type", "").lower()
            if tag == "input" and input_type == "password":
                if "password field" not in self.form_labels:
                    self.form_labels.append("password field")
            if tag in ("button", "input") and input_type in ("submit", "button"):
                btn_val = attr_map.get("value", "")
                if btn_val and btn_val not in self.form_labels:
                    self.form_labels.append(btn_val)

    def handle_endtag(self, tag):
        self.skip -= tag in ("script", "style", "noscript") and self.skip > 0
        self.in_title = False

    def handle_data(self, data):
        if self.in_title:
            self.title += data.strip()
        elif not self.skip and data.strip():
            self.words.append(data.strip())

def extract_details(url):
    """Return (title, text, form_labels). Text is None if extraction failed."""
    deadline = time.monotonic() + 10
    try:
        for _ in range(4):  # first request plus up to 3 redirects
            conn, reply = _request(*safe_target(url))
            try:
                if reply.status in (301, 302, 303, 307, 308):
                    url = urljoin(url, reply.getheader("Location", ""))
                    continue
                kind = reply.getheader("Content-Type", "").split(";")[0].strip().lower()
                if reply.status != 200 or kind not in ("text/html", "text/plain"):
                    break
                body = b""
                while chunk := reply.read1(8192):
                    body += chunk
                    if len(body) >= LIMIT:
                        body = body[:LIMIT]
                        break
                    if time.monotonic() > deadline:
                        return "", None, []
                text = body.decode("utf-8", "replace")
                if kind == "text/plain":
                    return "", text[:20000] or None, []
                reader = Reader()
                reader.feed(text)
                return (
                    reader.title[:200],
                    " ".join(reader.words)[:20000] or None,
                    reader.form_labels[:50],
                )
            finally:
                conn.close()
    except (OSError, ValueError, http.client.HTTPException):
        pass
    return "", None, []

def extract(url):
    """Return (title, text). Text is None if extraction failed."""
    title, text, _labels = extract_details(url)
    return title, text
