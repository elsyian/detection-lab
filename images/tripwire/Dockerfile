# tripwire-tokens (https://github.com/elsyian/tripwire-tokens): honeytoken
# listener plus the lab's decoy files.
FROM python:3.12.15-slim-bookworm

# Branch, tag or commit of elsyian/tripwire-tokens to install.
ARG TRIPWIRE_REF=main

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    NO_COLOR=1

RUN pip install --no-cache-dir "https://github.com/elsyian/tripwire-tokens/archive/${TRIPWIRE_REF}.tar.gz" \
    && groupadd --system --gid 10001 lab \
    && useradd --system --uid 10001 --gid lab --home-dir /nonexistent --shell /usr/sbin/nologin lab \
    && mkdir -p /data /decoys \
    && chown 10001:10001 /data /decoys

COPY --chmod=0755 images/tripwire/entrypoint.sh /usr/local/bin/lab-tripwire

USER 10001:10001
EXPOSE 8088/tcp
ENTRYPOINT ["/usr/local/bin/lab-tripwire"]
