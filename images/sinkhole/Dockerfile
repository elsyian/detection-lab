# sinkhole (https://github.com/elsyian/sinkhole) as the lab's DNS server.
FROM python:3.12.15-slim-bookworm

# Branch, tag or commit of elsyian/sinkhole to install. Pin a tag or SHA for
# reproducible builds: docker compose build --build-arg SINKHOLE_REF=<sha>
ARG SINKHOLE_REF=main

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    SINKHOLE_CONFIG=/etc/sinkhole/sinkhole.toml

# The package is pure-Python with no dependencies; the GitHub archive avoids
# needing git in the image.
RUN pip install --no-cache-dir "https://github.com/elsyian/sinkhole/archive/${SINKHOLE_REF}.tar.gz" \
    && groupadd --system --gid 10001 lab \
    && useradd --system --uid 10001 --gid lab --home-dir /nonexistent --shell /usr/sbin/nologin lab \
    && mkdir -p /data \
    && chown 10001:10001 /data

USER 10001:10001
EXPOSE 53/udp 53/tcp 8053/tcp
CMD ["sinkhole", "run"]
