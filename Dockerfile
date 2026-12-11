FROM python:3.12-slim AS runtime

RUN apt-get update && \
    apt-get install -y --no-install-recommends curl && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

# scapy는 패킷을 직접 캡처하는 native 센서만 쓴다. 공통 단계에서는 잠금 파일에서 빼고 설치하고,
# 센서 이미지(base)에서 libpcap과 함께 따로 설치한다.
COPY requirements.lock .
RUN awk '/^scapy==/ { skip = 1; print > "/tmp/scapy.lock"; next } \
         skip && /^ / { print > "/tmp/scapy.lock"; next } \
         { skip = 0; print }' requirements.lock > /tmp/console.lock && \
    test -s /tmp/scapy.lock && \
    pip install --no-cache-dir --require-hashes -r /tmp/console.lock && \
    rm /tmp/console.lock

COPY . .

RUN mkdir -p data/logs data/pcaps data/threatfeeds data/extracted

EXPOSE 38585

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -sf http://localhost:38585/health || exit 1

# DB 마이그레이션: docker compose run --rm db-migrate
ENTRYPOINT ["python", "-m", "netwatcher"]

FROM runtime AS base
RUN apt-get update && \
    apt-get install -y --no-install-recommends libpcap-dev && \
    rm -rf /var/lib/apt/lists/* && \
    pip install --no-cache-dir --require-hashes --no-deps -r /tmp/scapy.lock

FROM base AS native
CMD ["--component", "sensor"]

FROM base AS unprivileged
RUN groupadd --gid 10001 panopticon && \
    useradd --uid 10001 --gid 10001 --no-create-home panopticon && \
    chown -R 10001:10001 /app/data
USER 10001:10001

FROM unprivileged AS native-console
CMD ["--component", "console"]

# EVE 콘솔은 Suricata가 남긴 기록만 읽는다. 캡처 라이브러리(scapy, libpcap) 없이 돈다.
FROM runtime AS eve
RUN groupadd --gid 10001 panopticon && \
    useradd --uid 10001 --gid 10001 --no-create-home panopticon && \
    chown -R 10001:10001 /app/data
USER 10001:10001
