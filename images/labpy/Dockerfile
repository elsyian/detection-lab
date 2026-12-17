# Shared image for the stdlib-only lab helpers: victim, c2 and web.
FROM python:3.12.15-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/lab

RUN groupadd --system --gid 10001 lab \
    && useradd --system --uid 10001 --gid lab --home-dir /nonexistent --shell /usr/sbin/nologin lab

COPY labkit/ /opt/lab/labkit/

USER 10001:10001
WORKDIR /opt/lab
# The command is chosen per service in compose.yaml.
CMD ["python", "-m", "labkit.staticserver"]
