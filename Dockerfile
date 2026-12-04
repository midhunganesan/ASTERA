FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PORT=8002

WORKDIR /app

RUN addgroup --system guard && adduser --system --ingroup guard guard

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY contracts ./contracts
COPY guard ./guard
COPY agent_module ./agent_module
COPY static ./static
COPY fixtures ./fixtures

RUN chown -R guard:guard /app
USER guard

EXPOSE 8002

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8002/health', timeout=3)"

CMD ["uvicorn", "agent_module.api:app", "--host", "0.0.0.0", "--port", "8002"]

