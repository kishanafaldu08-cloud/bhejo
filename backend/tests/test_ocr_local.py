"""Optional: run the real OCR on local screenshots. Skipped unless BHEJO_SCREENSHOTS points to
a folder of images on your machine (they must never be committed)."""

import glob
import os

import pytest

FOLDER = os.environ.get("BHEJO_SCREENSHOTS")


@pytest.mark.skipif(not FOLDER, reason="set BHEJO_SCREENSHOTS to a local folder of screenshots")
def test_local_screenshots_parse():
    from app.ocr import image_to_lines
    from app.parsing import parse_lines

    files = sorted(glob.glob(os.path.join(FOLDER, "*.jp*g")) + glob.glob(os.path.join(FOLDER, "*.png")))
    assert files
    bad = []
    for f in files:
        p = parse_lines(image_to_lines(open(f, "rb").read()))
        if not (p.is_complete and p.status.value == "success"):
            bad.append(os.path.basename(f))
    assert not bad, f"could not read: {bad}"
