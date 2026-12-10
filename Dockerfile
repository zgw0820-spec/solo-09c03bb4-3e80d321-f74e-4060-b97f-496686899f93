# DTB slot-derivation & verification service — standard-library-only Python.
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8000 \
    DTB_MAX_BODY_MB=128

WORKDIR /app

# The application has zero third-party dependencies; requirements.txt is
# retained so generic `pip install -r requirements.txt` workflows still work.
COPY requirements.txt ./
COPY dtbsvc ./dtbsvc

EXPOSE 8000

HEALTHCHECK --interval=5s --timeout=3s --start-period=6s --retries=12 \
    CMD python -c "import os,urllib.request,sys; p=os.environ.get('PORT','8000'); sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:%s/healthz' % p, timeout=3).status == 200 else 1)"

# Shell form so $PORT is honoured; the service binds 0.0.0.0 inside the container.
CMD ["sh", "-c", "python -m dtbsvc.cli serve --host 0.0.0.0 --port \"${PORT:-8000}\""]
