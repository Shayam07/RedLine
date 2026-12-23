FROM python:3.13

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    REDLINE_WORKSPACE_ROOT=/app

WORKDIR /app

# The full image already includes git, which the verifier patch stage needs.
# This avoids apt-get at build time.

RUN groupadd --gid 10001 redline \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin redline

COPY packages /app/packages
COPY apps/api /app/apps/api
COPY fixtures /app/fixtures

RUN python -m pip install --no-cache-dir \
        -e /app/packages/analyzer \
        -e /app/packages/runner \
        -e /app/packages/verifier \
    && python -m pip install --no-cache-dir -e /app/apps/api

RUN mkdir -p /app/data && chown -R redline:redline /app

USER 10001:10001

EXPOSE 8000

CMD ["sh", "-c", "python -m alembic -c apps/api/alembic.ini upgrade head && exec uvicorn redline_api.main:app --host 0.0.0.0 --port 8000"]
