# syntax=docker/dockerfile:1.7

FROM python:3.12-slim AS builder
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
COPY apps/collector/pyproject.toml ./pyproject.toml
COPY apps/collector/src ./src

RUN python -m pip wheel --no-cache-dir --no-deps --wheel-dir /wheels .

FROM python:3.12-slim AS runtime
LABEL org.opencontainers.image.title="SentinelOps Log Collector" \
      org.opencontainers.image.description="Zero-dependency Python 3.12 log collector for SentinelOps Mini-SIEM" \
      org.opencontainers.image.version="0.1.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --gid 1001 sentinel \
 && useradd --uid 1001 --gid 1001 --no-create-home --shell /usr/sbin/nologin sentinel

COPY --from=builder /wheels /wheels
RUN python -m pip install --no-cache-dir --no-deps --root-user-action=ignore /wheels/*.whl \
 && rm -rf /wheels /root/.cache

WORKDIR /app
USER sentinel

ENTRYPOINT ["sentinelops-collector"]
CMD ["--help"]
