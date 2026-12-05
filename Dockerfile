# Telegram Spam & Scam Detector — container image for free cloud servers (Render, Koyeb, Oracle/VPS).
#   docker build -t spam-bot .                         with screenshot OCR (slim settings fit 512 MB, see render.yaml)
#   docker build -t spam-bot --build-arg WITH_OCR=0 .  without OCR (smaller image)
FROM python:3.12-slim

ARG WITH_OCR=1
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    SANDBOX_MODE=process ENABLE_OCR=0 SANDBOX_MEM_MB=250 OCR_MODEL_DIR=/app/ocr_models

WORKDIR /app
RUN useradd --create-home --uid 1000 app

COPY requirements-cloud.txt .
RUN pip install -r requirements-cloud.txt \
 && if [ "$WITH_OCR" = "1" ]; then pip install "rapidocr>=3.0" "onnxruntime>=1.20" "pillow>=10"; fi

COPY src/ src/
COPY bot/ bot/
COPY sandbox/client.py sandbox/client.py
COPY sandbox/analyzer/ sandbox/analyzer/
COPY models/ models/

# OCR models are downloaded at build time by reading a test picture: RapidOCR loads models lazily, so merely
# creating the engine downloads nothing (that left the image without models -> PermissionError at run time).
RUN if [ "$WITH_OCR" = "1" ]; then python -c "import sys; sys.path.insert(0, 'sandbox/analyzer'); import image_ocr; \
      n = image_ocr.warmup(); print('OCR warm-up read', n, 'lines'); import os; print(sorted(os.listdir('/app/ocr_models')))"; fi \
 && mkdir -p data/collected && chown -R app:app /app

USER app
EXPOSE 8080
CMD ["python", "-u", "bot/bot.py"]
