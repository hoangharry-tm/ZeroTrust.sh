# Pinned slim base (tag, not "latest"). The app runs as a non-root user and
# generates its SECRET_KEY at startup; no secret is baked into the image.
FROM python:3.12-slim-bookworm

RUN useradd --create-home --uid 10001 appuser
WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py zt_seed.py ./

USER appuser
EXPOSE 5000
CMD ["python", "app.py"]
