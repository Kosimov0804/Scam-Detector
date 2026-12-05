"""
Screenshot OCR — runs INSIDE the sandbox VM (decoding untrusted images is
another place where parser bugs live, so it happens on the disposable machine).

Returns every text line with its position and the colour of the bubble behind
it. The bot (src/chat_screenshot.py) then rebuilds the conversation from this:
position + bubble colour tell "their" messages from "yours".

OCR engine: RapidOCR (PaddleOCR PP-OCRv5 models on onnxruntime) — reused, not ours.
We use the PP-OCRv5 "eslav" recognition model: it reads Latin (English, Uzbek
Latin with o'/g') AND Cyrillic (Russian, Uzbek Cyrillic) in one pass.
"""
import gc
import io

import numpy as np
from PIL import Image

import os

Image.MAX_IMAGE_PIXELS = 40_000_000  # refuse decompression bombs
# memory knobs for small servers (512 MB): OCR_UPSCALE=0 OCR_MAX_SIDE=1600 OCR_THREADS=1
MAX_SIDE = int(os.environ.get("OCR_MAX_SIDE", "2400"))
UPSCALE = os.environ.get("OCR_UPSCALE", "1") != "0"
THREADS = int(os.environ.get("OCR_THREADS", "-1"))
_ENGINE = None


def _engine():
    global _ENGINE
    if _ENGINE is None:
        import logging
        logging.getLogger("RapidOCR").setLevel(logging.ERROR)
        from rapidocr import LangRec, ModelType, OCRVersion, RapidOCR
        params = {"Rec.lang_type": LangRec.ESLAV, "Rec.ocr_version": OCRVersion.PPOCRV5, "Rec.model_type": ModelType.MOBILE}
        if THREADS > 0:                                   # only when set: defaults stay exactly as before
            params.update({"EngineConfig.onnxruntime.intra_op_num_threads": THREADS,
                           "EngineConfig.onnxruntime.inter_op_num_threads": 1})
        if "OCR_REC_BATCH" in os.environ:            # small servers: recognise text lines one by one
            params["Rec.rec_batch_num"] = int(os.environ["OCR_REC_BATCH"])
            params["Cls.cls_batch_num"] = int(os.environ["OCR_REC_BATCH"])
        if "OCR_DET_SIDE" in os.environ:             # small servers: smaller working size for the text detector
            params["Det.limit_side_len"] = int(os.environ["OCR_DET_SIDE"])
        if "OCR_MAX_SIDE" in os.environ:
            params["Global.max_side_len"] = MAX_SIDE
        if os.environ.get("OCR_MODEL_DIR"):          # models in a folder the app owns (Docker: /app/ocr_models)
            params["Global.model_root_dir"] = os.environ["OCR_MODEL_DIR"]
        _ENGINE = RapidOCR(params=params)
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


def _text_colour(arr: np.ndarray, x0: int, y0: int, x1: int, y1: int, bg: list[int]) -> list[int]:
    """Average colour of the pixels that clearly differ from the bubble = the text colour
    (sender names and links are coloured, normal message text is white/black)."""
    box = arr[y0:y1 + 1, x0:x1 + 1].reshape(-1, 3).astype(np.int32)
    if len(box) == 0:
        return list(bg)
    d = np.abs(box - np.array(bg)).sum(1)
    ink = box[d > max(60, np.percentile(d, 80))]
    return [int(v) for v in ink.mean(0)] if len(ink) else list(bg)


def _tail_ink(arr: np.ndarray, x0: int, y0: int, x1: int, y1: int, fg: list[int]) -> float:
    """Share of text-coloured pixels just RIGHT of a text box. Telegram draws read-receipt ticks
    (✓ / ✓✓) right after the time of YOUR messages only; OCR does not read them as text."""
    h = max(y1 - y0, 1)
    reg = arr[y0:y1 + 1, x1 + 2:min(x1 + 2 + int(1.8 * h), arr.shape[1] - 1)].reshape(-1, 3).astype(np.float64)
    if len(reg) == 0:
        return 0.0
    close = (np.abs(reg - np.array(fg)).max(1) <= 45).mean()
    # JPEG-robust variant: pixels on the colour line from bubble to time-text colour (same hue as the time)
    bg = _bubble_colour(arr, x0, y0, x1, y1)
    b = np.array(bg, np.float64)
    v = np.array(fg, np.float64) - b
    L = float(v @ v) + 1e-6
    t = ((reg - b) @ v) / L
    resid = np.linalg.norm((reg - b) - np.outer(t, v), axis=1)
    proj = ((t > 0.45) & (t < 1.6) & (resid < 40)).mean()
    return round(float(max(close, proj)), 3)


TILE = os.environ.get("OCR_TILE", "0") == "1"
DET_SIDE = int(os.environ.get("OCR_DET_SIDE", "0") or 0)


def _pad_small_side(a: np.ndarray) -> np.ndarray:
    """With OCR_DET_SIDE set, the detector scales the SHORTEST side up to that size: a thin 360x60 strip became
    3840x640 and used 515 MB. Pad short sides with the picture's own background colour instead (bottom/right, so
    coordinates stay valid) — no stretching, same text, low memory."""
    if not DET_SIDE:
        return a
    h, w = a.shape[:2]
    if h >= DET_SIDE and w >= DET_SIDE:
        return a
    out = np.empty((max(h, DET_SIDE), max(w, DET_SIDE), 3), dtype=a.dtype)
    out[:] = a[-1, -1]
    out[:h, :w] = a
    return out


def _strips(h: int, w: int):
    """Tall screenshots are read in overlapping horizontal strips (OCR_TILE=1): each strip is small, so peak memory
    stays low however tall the screenshot is. Yields (top, bottom, keep_from, keep_to)."""
    if not TILE or h <= int(w * 1.3):
        yield 0, h, 0, h
        return
    step, overlap = int(w * 1.0), 80
    top = 0
    while top < h:
        bottom = min(h, top + step + overlap)
        if h - bottom < step * 0.6:     # never leave a thin last strip: the detector would blow it up (min side -> 736 px)
            bottom = h
        keep_from = 0 if top == 0 else top + overlap // 2
        keep_to = h if bottom >= h else bottom - overlap // 2
        yield top, bottom, keep_from, keep_to
        if bottom >= h:
            break
        top += step


def warmup() -> int:
    """Run one real OCR on a small generated picture. RapidOCR loads (and on first use DOWNLOADS) its detector,
    classifier and recogniser models lazily, only when text is actually read — creating the engine is not enough.
    Called at Docker build time so the image already contains every model. Returns the number of lines read."""
    from PIL import ImageDraw
    img = Image.new("RGB", (360, 90), (255, 255, 255))
    d = ImageDraw.Draw(img)
    d.text((10, 15), "Salom 12:30 test", fill=(0, 0, 0))
    d.text((10, 50), "Privet OCR warmup", fill=(0, 0, 0))
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return len(ocr_image(buf.getvalue())["lines"])


def ocr_image(data: bytes) -> dict:
    img = Image.open(io.BytesIO(data))
    img.load()
    img = img.convert("RGB")
    scale = 1.0
    if UPSCALE and max(img.size) < 1400:
        # small screenshots (zoomed-out desktop windows) have tiny text: enlarging 2x makes OCR
        # confuse far fewer characters (google -> g00gle)
        scale = 2.0
        img = img.resize((img.width * 2, img.height * 2), Image.LANCZOS)
    elif max(img.size) > MAX_SIDE:
        scale = MAX_SIDE / max(img.size)
        img = img.resize((int(img.width * scale), int(img.height * scale)))
    max_w = int(os.environ.get("OCR_MAX_WIDTH", "0"))
    if max_w and img.width > max_w:              # small servers: phone screenshots have big text, 720 px is plenty
        k = max_w / img.width
        img = img.resize((max_w, int(img.height * k)), Image.LANCZOS)
    arr = np.asarray(img)
    del img
    found = []
    for top, bottom, keep_from, keep_to in _strips(arr.shape[0], arr.shape[1]):
        res = _engine()(_pad_small_side(arr[top:bottom, :, ::-1]).copy())  # engine expects BGR
        if res is None or getattr(res, "boxes", None) is None:
            continue
        for box, txt, sc in zip(res.boxes, res.txts, res.scores):
            xs, ys = [p[0] for p in box], [p[1] + top for p in box]
            cy = (min(ys) + max(ys)) / 2
            if keep_from <= cy < keep_to:          # a line in the overlap is kept by one strip only
                found.append((xs, ys, txt, sc))
        del res
        gc.collect()
    lines = []
    for xs, ys, txt, sc in found:
            x0, y0, x1, y1 = int(min(xs)), int(min(ys)), int(max(xs)), int(max(ys))
            bg = _bubble_colour(arr, x0, y0, x1, y1)
            fg = _text_colour(arr, x0, y0, x1, y1, bg)
            lines.append({"text": str(txt), "score": round(float(sc), 3), "box": [x0, y0, x1, y1],
                          "bg": bg, "fg": fg, "tail_ink": _tail_ink(arr, x0, y0, x1, y1, fg)})
    return {"width": arr.shape[1], "height": arr.shape[0], "lines": lines}


if __name__ == "__main__":
    import json
    import sys
    with open(sys.argv[1], "rb") as f:
        print(json.dumps(ocr_image(f.read()), ensure_ascii=False, indent=1))
