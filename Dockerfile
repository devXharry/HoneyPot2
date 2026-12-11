# ==============================================================================
# Stage 1: Dependency Builder
# ==============================================================================
FROM python:3.11-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libffi-dev \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip wheel --wheel-dir /wheels -r requirements.txt

# ==============================================================================
# Stage 2: Hardened Non-Root Runtime Image
# ==============================================================================
FROM python:3.11-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/home/sentinel/.local/bin:${PATH}"

RUN groupadd --gid 10001 sentinel \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin sentinel

WORKDIR /app

COPY --from=builder /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links=/wheels /wheels/* \
    && rm -rf /wheels

COPY --chown=10001:10001 config ./config
COPY --chown=10001:10001 src ./src
COPY --chown=10001:10001 dashboard.py generate_mock_traffic.py test_suite.py main.py ./

RUN mkdir -p /app/logs /app/data \
    && chown -R 10001:10001 /app/logs /app/data

USER 10001:10001

EXPOSE 2222 8501

ENTRYPOINT ["python", "main.py"]
CMD ["server"]
