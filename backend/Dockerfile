FROM python:3.11-slim

# Fail fast and log straight through, so container output is useful.
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app ./app

# The demo seed is shared team state, mounted rather than baked in so a change
# to it does not require rebuilding the image.
ENV CLARA_SEED_PATH=/seed/demo-tenant.json

EXPOSE 8000

HEALTHCHECK --interval=15s --timeout=3s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request;urllib.request.urlopen('http://localhost:8000/api/health')"

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
