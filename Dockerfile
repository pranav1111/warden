# Warden image, same pattern as Paragraf's. Deliberately simple: Project 3 (Chain of Custody) hardens both (non-root user, smaller base,
# pinned digests, scanning, signing) and uses this version as its "before" measurement.
FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 UV_LINK_MODE=copy \
    WARDEN_DEVICE=cpu PATH="/app/.venv/bin:$PATH"
COPY --from=ghcr.io/astral-sh/uv:0.13.3 /uv /usr/local/bin/uv
WORKDIR /app

# Dependencies first (cached layer), without the packages for training and tests. The two spaCy models are normal dependencies in uv.lock.
COPY pyproject.toml uv.lock README.md LICENSE ./
RUN uv sync --frozen --no-default-groups --no-install-project

COPY src ./src
COPY policy.yaml ./
COPY policies ./policies
RUN uv sync --frozen --no-default-groups

# The trained classifier is not in the image: it is mounted read-only (docker-compose.yml).
EXPOSE 8080
CMD ["uvicorn", "warden.app:app", "--host", "0.0.0.0", "--port", "8080"]
