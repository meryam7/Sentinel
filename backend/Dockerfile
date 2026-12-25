FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY alembic.ini ./
COPY alembic alembic
COPY app app
COPY scripts scripts
COPY ml_reports ml_reports
# The volume mounted here inherits this ownership.
RUN useradd --system --uid 10001 sentinel && mkdir -p /data/uploads && chown -R sentinel /data
USER sentinel
ENV UPLOAD_DIR=/data/uploads
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
