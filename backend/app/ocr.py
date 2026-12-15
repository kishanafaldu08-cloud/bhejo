"""OCR wrapper. The model loads once per function instance, not per request."""

from __future__ import annotations

from functools import lru_cache


@lru_cache(maxsize=1)
def _engine():
    from rapidocr_onnxruntime import RapidOCR  # imported lazily: heavy, and not needed for text messages
    return RapidOCR()


def image_to_lines(image_bytes: bytes) -> list[str]:
    import cv2
    import numpy as np

    arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None:
        raise ValueError("not an image")
    h, w = img.shape[:2]
    if max(h, w) > 2000:  # big photos slow OCR down without helping accuracy
        scale = 2000 / max(h, w)
        img = cv2.resize(img, (int(w * scale), int(h * scale)), interpolation=cv2.INTER_AREA)
    result, _ = _engine()(img)
    return [r[1] for r in (result or [])]
