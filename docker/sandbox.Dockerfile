# Sandbox image for the optional Docker runner (packages/runner).
# Build: docker build -f docker/sandbox.Dockerfile -t redline-sandbox:local .
# The fixture target is mounted at /workspace at run time, not baked in.
FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd --gid 10001 redline \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin redline

# Dependencies for the FastAPI demo fixture. Other targets can use a custom image
# through SandboxPolicy.image.
RUN python -m pip install --no-cache-dir \
        "fastapi>=0.115,<1.0" \
        "httpx>=0.27,<1.0" \
        "pytest>=8.0,<10.0" \
        "SQLAlchemy>=2.0,<3.0"

USER 10001:10001
WORKDIR /workspace

CMD ["python"]
