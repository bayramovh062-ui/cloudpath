"""Read the text out of a QR code image. Pure image decoding: nothing is fetched or opened.

Needs the optional packages `opencv-python-headless` and `numpy` (see requirements.txt).
The decoded text is only *returned*; the caller decides to analyse it with qrguard.analyze.
"""
from __future__ import annotations

MAX_SIDE = 4000  # refuse absurdly large images (decompression-bomb style input)


class DecodeError(Exception):
    """User-facing reason (Azerbaijani) why no link could be read from the image."""


def decode_qr(image_bytes: bytes) -> str:
    try:
        import cv2
        import numpy as np
    except ImportError as exc:
        raise DecodeError(
            "QR şəkli oxuma üçün `pip install opencv-python-headless` lazımdır."
        ) from exc

    if not image_bytes:
        raise DecodeError("Şəkil boşdur.")
    image = cv2.imdecode(np.frombuffer(image_bytes, dtype=np.uint8), cv2.IMREAD_COLOR)
    if image is None:
        raise DecodeError("Fayl şəkil kimi oxunmadı (PNG, JPG və ya WEBP göndərin).")
    height, width = image.shape[:2]
    if max(height, width) > MAX_SIDE:
        raise DecodeError("Şəkil çox böyükdür.")

    detector = cv2.QRCodeDetector()
    text, _, _ = detector.detectAndDecode(image)
    if not text:
        # Small codes often decode only after upscaling.
        bigger = cv2.resize(image, None, fx=2, fy=2, interpolation=cv2.INTER_CUBIC)
        text, _, _ = detector.detectAndDecode(bigger)
    if not text:
        raise DecodeError("Şəkildə QR kod tapılmadı. Daha aydın və yaxın şəkil çəkin.")
    return text.strip()
