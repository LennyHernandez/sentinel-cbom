FROM python:3.13-slim-trixie

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

RUN apt-get update \
    && apt-get install --no-install-recommends -y \
        fonts-dejavu-core \
        libharfbuzz-subset0 \
        libpango-1.0-0 \
        libpangoft2-1.0-0 \
        openssl \
        passwd \
    && rm -rf /var/lib/apt/lists/*

COPY pyproject.toml README.md ./
COPY src/ ./src/

RUN python -m pip install --no-cache-dir ".[pdf]" \
    && useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin sentinel \
    && mkdir -p /app/reports \
    && chown sentinel:sentinel /app/reports

COPY examples/ ./examples/
COPY scope_allowlist.json ./

USER sentinel

ENTRYPOINT ["sentinel-cbom"]
CMD ["--help"]
