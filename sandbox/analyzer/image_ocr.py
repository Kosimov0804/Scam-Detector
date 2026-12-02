"""
Screenshot OCR — runs INSIDE the sandbox VM (decoding untrusted images is
another place where parser bugs live, so it happens on the disposable machine).

Returns every text line with its position and the colour of the bubble behind
it. The bot (src/chat_screenshot.py) then rebuilds the conversation from this:
position + bubble colour tell "their" messages from "yours".

OCR engine: RapidOCR (PaddleOCR PP-OCR models on onnxruntime) — reused, not ours.
"""
import io

import numpy as np
from PIL import Image

Image.MAX_IMAGE_PIXELS = 40_000_000  # refuse decompression bombs
MAX_SIDE = 2400
_ENGINE = None


def _engine():
    global _ENGINE
    if _ENGINE is None:
        import logging
        logging.getLogger("RapidOCR").setLevel(logging.ERROR)
        from rapidocr import RapidOCR
        _ENGINE = RapidOCR()
    return _ENGINE


def _bubble_colour(arr: np.ndarray, x0: int, y0: int, x1: int, y1: int) -> list[int]:
    """Most common (quantised) colour in a thin frame around the text box = the bubble background."""
    h, w = arr.shape[:2]
    pad = 4
    xa, xb, ya, yb = max(x0 - pad, 0), min(x1 + pad, w - 1), max(y0 - pad, 0), min(y1 + pad, h - 1)
    frame = np.concatenate([arr[ya:ya + 2, xa:xb].reshape(-1, 3), arr[yb - 1:yb + 1, xa:xb].reshape(-1, 3),
                            arr[ya:yb, xa:xa + 2].reshape(-1, 3), arr[ya:yb, xb - 1:xb + 1].reshape(-1, 3)])
    if len(frame) == 0:
        return [0, 0, 0]
    q = (frame // 8).astype(np.int32)
    keys = q[:, 0] * 1024 + q[:, 1] * 32 + q[:, 2]
    mode = np.bincount(keys).argmax()
    sel = frame[keys == mode]
    return [int(v) for v in sel.mean(0)]


def ocr_image(data: bytes) -> dict:
    img = Image.open(io.BytesIO(data))
    img.load()
    img = img.convert("RGB")
    scale = 1.0
    if max(img.size) > MAX_SIDE:
        scale = MAX_SIDE / max(img.size)
        img = img.resize((int(img.width * scale), int(img.height * scale)))
    arr = np.asarray(img)
    res = _engine()(arr[:, :, ::-1].copy())  # engine expects BGR
    lines = []
    if res is not None and getattr(res, "boxes", None) is not None:
        for box, txt, sc in zip(res.boxes, res.txts, res.scores):
            xs, ys = [p[0] for p in box], [p[1] for p in box]
            x0, y0, x1, y1 = int(min(xs)), int(min(ys)), int(max(xs)), int(max(ys))
            lines.append({"text": str(txt), "score": round(float(sc), 3), "box": [x0, y0, x1, y1],
                          "bg": _bubble_colour(arr, x0, y0, x1, y1)})
    return {"width": arr.shape[1], "height": arr.shape[0], "lines": lines}


if __name__ == "__main__":
    import json
    import sys
    with open(sys.argv[1], "rb") as f:
        print(json.dumps(ocr_image(f.read()), ensure_ascii=False, indent=1))
