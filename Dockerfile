# One container that serves the interface and the API, for hosts that run a single service (see render.yaml).
# docker-compose.yml builds backend/ and frontend/ separately instead.
FROM node:24-alpine AS web
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend .
RUN npm run build

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY backend/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY backend/alembic.ini ./
COPY backend/alembic alembic
COPY backend/app app
COPY backend/ml_reports ml_reports
COPY --from=web /src/dist static
RUN useradd --system --uid 10001 sentinel && mkdir -p /data/uploads && chown -R sentinel /data
USER sentinel
# One math thread: small hosts have a fraction of a CPU, and each extra thread reserves memory.
ENV UPLOAD_DIR=/data/uploads STATIC_DIR=/app/static OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
