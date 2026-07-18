# Alternative to the VM installer: same pipeline, containerised.
FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential libxml2-dev libxslt1-dev zlib1g-dev curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
RUN pip install --no-cache-dir \
      lxml pyyaml phonenumbers spacy \
      fastapi "uvicorn[standard]" python-multipart \
 && pip install --no-cache-dir \
      https://github.com/explosion/spacy-models/releases/download/en_core_web_md-3.8.0/en_core_web_md-3.8.0-py3-none-any.whl

COPY redactor/ ./redactor/
COPY server/   ./server/
COPY web/      ./web/
COPY policy/   ./policy/

# Fail the build rather than ship an image whose model is missing.
RUN python -c "import spacy; spacy.load('en_core_web_md')"

ENV PYTHONUNBUFFERED=1 REDACTOR_WORK=/tmp/redactor REDACTOR_WORKERS=4
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=40s \
  CMD curl -fsS localhost:8000/api/health || exit 1
CMD ["uvicorn","server.app:app","--host","0.0.0.0","--port","8000","--workers","1"]
