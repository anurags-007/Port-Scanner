# Multi-stage lightweight Dockerfile for Port-Scanner Web & API
FROM python:3.12-slim as builder

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --user -r requirements.txt

FROM python:3.12-slim

# Create unprivileged user for security
RUN groupadd -r scanner && useradd -r -g scanner scanner

WORKDIR /app
COPY --from=builder /root/.local /home/scanner/.local
COPY . /app

ENV PATH=/home/scanner/.local/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    MAX_PORTS_WEB=100 \
    MAX_CONCURRENCY_WEB=50 \
    RATE_LIMIT_PER_MIN=10 \
    ALLOW_PRIVATE_NETWORKS=false \
    PORT=8000

RUN chown -R scanner:scanner /app
USER scanner

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:' + str(__import__('os').getenv('PORT', 8000)) + '/health')" || exit 1

CMD ["sh", "-c", "uvicorn web.app:app --host 0.0.0.0 --port ${PORT:-8000}"]
