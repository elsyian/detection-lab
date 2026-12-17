# One-shot analyst job: beaconhunter + attack-bingo + the lab report builder.
FROM python:3.12.15-slim-bookworm

ARG BEACONHUNTER_REF=main
ARG ATTACK_BINGO_REF=main

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/lab

RUN pip install --no-cache-dir \
        "https://github.com/elsyian/beaconhunter/archive/${BEACONHUNTER_REF}.tar.gz" \
        "https://github.com/elsyian/attack-bingo/archive/${ATTACK_BINGO_REF}.tar.gz" \
    && groupadd --system --gid 10001 lab \
    && useradd --system --uid 10001 --gid lab --home-dir /nonexistent --shell /usr/sbin/nologin lab

COPY labkit/ /opt/lab/labkit/

USER 10001:10001
WORKDIR /opt/lab
CMD ["python", "-m", "labkit.report"]
