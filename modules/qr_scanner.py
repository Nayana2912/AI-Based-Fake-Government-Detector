"""Safe QR code image validation and decoding using Pillow and OpenCV.

Security notes:
- Enforces file extension (.png, .jpg, .jpeg), maximum size (5 MB), magic bytes,
  Pillow verification, and pixel count limits (decompression bomb defense).
- Processes uploads in memory without executing embedded scripts or auto-opening
  extracted URLs.
- Validates extracted URLs for HTTP/HTTPS syntax and blocks private/local targets.
"""
import io
import ipaddress
import uuid
from pathlib import Path
from urllib.parse import urlparse

import cv2
import numpy as np
from PIL import Image, ImageOps, UnidentifiedImageError

from modules.url_checker import validate_url

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg"}
ALLOWED_FORMATS = {"PNG", "JPEG"}
Image.MAX_IMAGE_PIXELS = 25_000_000


def safe_filename(original_name: str) -> str:
    """Generate a random safe filename keeping only an allowed image extension."""
    ext = Path(original_name or "").suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        ext = ".png"
    return f"qr_{uuid.uuid4().hex}{ext}"


def _has_valid_magic_bytes(data: bytes, ext: str) -> bool:
    if ext == ".png":
        return data.startswith(b"\x89PNG\r\n\x1a\n")
    if ext in (".jpg", ".jpeg"):
        return data.startswith(b"\xff\xd8\xff")
    return False


def is_safe_extracted_url(text: str) -> tuple[bool, str, str]:
    """Validate an extracted QR payload as a public HTTP/HTTPS URL without fetching it."""
    ok, cleaned = validate_url(text)
    if not ok:
        return False, cleaned, "qr_unsafe_url"
    try:
        parts = urlparse(cleaned)
    except ValueError:
        return False, cleaned, "qr_unsafe_url"
    if "@" in parts.netloc or parts.username or parts.password:
        return False, cleaned, "qr_unsafe_url"
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if not host:
        return False, cleaned, "qr_unsafe_url"
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        return False, cleaned, "qr_unsafe_url"
    try:
        ip = ipaddress.ip_address(host)
        if not ip.is_global or ip.is_multicast or getattr(ip, "ipv4_mapped", None):
            return False, cleaned, "qr_unsafe_url"
    except ValueError:
        pass
    return True, cleaned, ""


def _decode_variants(bgr: np.ndarray) -> list[str]:
    """Try OpenCV QRCodeDetector across full image, rescaled views, and contour crops."""
    detector = cv2.QRCodeDetector()
    found: list[str] = []

    def add(val: str):
        val = (val or "").strip()
        if val and val not in found:
            found.append(val)

    def try_image(img_arr: np.ndarray):
        try:
            ok, decoded, _pts, _ = detector.detectAndDecodeMulti(img_arr)
            if ok and decoded is not None:
                for item in decoded:
                    add(item)
        except cv2.error:
            pass
        try:
            single, _pts, _ = detector.detectAndDecode(img_arr)
            add(single)
        except cv2.error:
            pass

    try_image(bgr)

    # Also locate candidate dark square regions (handles multiple QR codes in screenshots).
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    _, bw = cv2.threshold(255 - gray, 40, 255, cv2.THRESH_BINARY)
    kernel = cv2.getStructuringElement(cv2.MORPH_RECT, (25, 25))
    closed = cv2.morphologyEx(bw, cv2.MORPH_CLOSE, kernel)
    contours, _ = cv2.findContours(closed, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    for cnt in contours:
        rx, ry, rw, rh = cv2.boundingRect(cnt)
        if rw < 30 or rh < 30:
            continue
        crop = bgr[ry : ry + rh, rx : rx + rw]
        for scale in (1.0, 0.5, 2.0):
            candidate = (
                crop
                if scale == 1.0
                else cv2.resize(crop, None, fx=scale, fy=scale, interpolation=cv2.INTER_LINEAR)
            )
            padded = cv2.copyMakeBorder(
                candidate, 16, 16, 16, 16, cv2.BORDER_CONSTANT, value=(255, 255, 255)
            )
            try:
                text, _pts, _ = detector.detectAndDecode(padded)
            except cv2.error:
                text = ""
            if text:
                add(text)
                break

    if not found:
        try_image(gray)
    if not found:
        _, thresh = cv2.threshold(gray, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
        try_image(thresh)
        try_image(cv2.bitwise_not(thresh))
    return found


def decode_qr_image(data: bytes, filename: str = "") -> dict:
    """Validate an uploaded image and decode any QR codes inside it."""
    if not data:
        return {"ok": False, "error": "qr_no_file", "entries": [], "safe_name": ""}
    if len(data) > MAX_UPLOAD_BYTES:
        return {"ok": False, "error": "qr_too_large", "entries": [], "safe_name": ""}

    ext = Path(filename or "").suffix.lower()
    if ext not in ALLOWED_EXTENSIONS or not _has_valid_magic_bytes(data, ext):
        return {"ok": False, "error": "qr_invalid_file", "entries": [], "safe_name": ""}

    generated_name = safe_filename(filename)

    try:
        with Image.open(io.BytesIO(data)) as verify_img:
            if verify_img.format not in ALLOWED_FORMATS:
                return {"ok": False, "error": "qr_invalid_file", "entries": [], "safe_name": generated_name}
            verify_img.verify()

        with Image.open(io.BytesIO(data)) as img:
            if img.format not in ALLOWED_FORMATS:
                return {"ok": False, "error": "qr_invalid_file", "entries": [], "safe_name": generated_name}
            img = ImageOps.exif_transpose(img)
            if img.mode in ("RGBA", "LA") or (img.mode == "P" and "transparency" in img.info):
                rgba = img.convert("RGBA")
                bg = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
                img = Image.alpha_composite(bg, rgba).convert("RGB")
            else:
                img = img.convert("RGB")
            if max(img.size) > 2000:
                img.thumbnail((2000, 2000), Image.Resampling.LANCZOS)
            bgr = np.array(img)[:, :, ::-1].copy()
    except (UnidentifiedImageError, Image.DecompressionBombError, OSError, ValueError):
        return {"ok": False, "error": "qr_invalid_file", "entries": [], "safe_name": generated_name}

    raw_values = _decode_variants(bgr)
    if not raw_values:
        return {"ok": False, "error": "qr_none_found", "entries": [], "safe_name": generated_name}

    entries = []
    for raw in raw_values:
        valid_url, cleaned, reason = is_safe_extracted_url(raw)
        entries.append({
            "raw": raw[:2048],
            "url": cleaned if valid_url else "",
            "is_valid_url": valid_url,
            "reason": reason,
        })
    return {"ok": True, "error": None, "entries": entries, "safe_name": generated_name}
