"""
One analysis in one short-lived process — used by SANDBOX_MODE=process (cloud servers without KVM).

  python -I run_one.py file <name>   < raw bytes       -> file_analyzer JSON
  python -I run_one.py url           < url             -> url_inspector JSON
  python -I run_one.py telegram      < url             -> Telegram channel/post JSON
  python -I run_one.py image         < raw bytes       -> OCR JSON (only if ENABLE_OCR=1)

The parent (sandbox/client.py) starts this with hard resource limits (memory, CPU time, file
size, open files, no core dumps) in an empty temporary directory, so a malicious file that
crashes or exploits a parser only affects this throw-away process.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def main():
    kind = sys.argv[1]
    data = sys.stdin.buffer.read()
    if kind == "file":
        from file_analyzer import analyze_bytes
        out = analyze_bytes(data, sys.argv[2] if len(sys.argv) > 2 else "sample")
    elif kind == "url":
        from url_inspector import inspect_url
        out = inspect_url(data.decode("utf-8", "replace").strip())
    elif kind == "telegram":
        from url_inspector import inspect_telegram
        out = inspect_telegram(data.decode("utf-8", "replace").strip())
    elif kind == "image":
        import logging
        logging.disable(logging.CRITICAL)
        from image_ocr import ocr_image
        out = ocr_image(data)
    else:
        out = {"error": f"unknown analysis {kind}"}
    sys.stdout.write(json.dumps(out, default=str))


if __name__ == "__main__":
    main()
