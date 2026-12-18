FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PYTHONPATH=/app/src
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src ./src
COPY web ./web
COPY data/samples ./data/samples
RUN useradd --system --uid 10001 app && mkdir -p /app/data && chown -R app /app/data
USER app
ENV INTERNSHIELD_HOST=0.0.0.0 INTERNSHIELD_DB=/app/data/internshield.db
EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=3s CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:5000/api/health')"
# WEB_CONCURRENCY lets the orchestrator (Compose/K8s/Render) control worker count
# without rebuilding the image.  Defaults to 2 if not set, which is safe on 1-2 vCPUs.
# --timeout 30 matches the HEALTHCHECK interval and makes the intent explicit.
CMD ["sh","-c","gunicorn -b 0.0.0.0:5000 -w ${WEB_CONCURRENCY:-2} --timeout 30 internshield.app:create_app()"]
