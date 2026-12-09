FROM node:22-slim AS frontend
WORKDIR /frontend
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend ./
RUN npm run build

FROM python:3.12-slim AS backend
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 DATABASE_PATH=/app/data/meli_cti.db
WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
COPY --from=frontend /src/meli_cti/web ./src/meli_cti/web
RUN pip install --no-cache-dir . \
    && python -c "from importlib.resources import files; p = files('meli_cti'); assert p.joinpath('web/index.html').is_file(); assert p.joinpath('schema.sql').is_file()" \
    && groupadd --gid 10001 cti \
    && useradd --no-log-init --uid 10001 --gid 10001 --create-home cti \
    && mkdir /app/data \
    && chown cti:cti /app/data

FROM backend AS test
COPY tests ./tests
RUN pip install --no-cache-dir ".[dev]"
USER 10001:10001
CMD ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]

FROM backend AS runtime
USER 10001:10001
EXPOSE 8000
HEALTHCHECK --interval=10s --timeout=5s --start-period=20s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).close()"
CMD ["uvicorn", "meli_cti.main:app", "--host", "0.0.0.0", "--port", "8000"]
