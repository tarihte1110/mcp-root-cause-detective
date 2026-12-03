# Çok aşamalı hafif üretim imajı (mcp-root-cause-detective)
FROM python:3.12-slim AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Sistem genelinde uv kurulumu ve bağımlılıkların hızlı derlenmesi
RUN pip install --no-cache-dir uv

COPY pyproject.toml README.md LICENSE ./
COPY src ./src

# İzole sanal ortam içine yalnızca çalışma zamanı bağımlılıklarını kur
RUN uv venv /app/.venv && \
    uv pip install --python /app/.venv/bin/python --no-cache .

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH"

# Güvenlik için root olmayan kullanıcı oluştur
RUN useradd --create-home --shell /bin/bash appuser

WORKDIR /app
COPY --from=builder /app/.venv /app/.venv
COPY --from=builder /app/src /app/src

USER appuser

EXPOSE 8000

# Konteyner ortamında varsayılan olarak Streamable HTTP transportu ile başlat
ENTRYPOINT ["mcp-root-cause-detective"]
CMD ["--transport", "streamable-http", "--host", "0.0.0.0", "--port", "8000"]
