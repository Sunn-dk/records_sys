FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app/source

WORKDIR /app

RUN groupadd --system appgroup && useradd --system --gid appgroup --create-home appuser

RUN pip install --no-cache-dir \
    "argon2-cffi>=25.1.0" \
    "fastapi>=0.115.0" \
    "jinja2>=3.1.4" \
    "psycopg[binary]>=3.2.0" \
    "psycopg-pool>=3.2.0" \
    "pydantic>=2.9.0" \
    "python-multipart>=0.0.12" \
    "uvicorn[standard]>=0.32.0"

COPY --chown=appuser:appgroup source /app/source

USER appuser

EXPOSE 8000

CMD ["uvicorn", "app.main:get_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
