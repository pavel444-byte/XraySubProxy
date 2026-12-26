FROM python:3.12-slim AS xray
ARG TARGETARCH
ARG XRAY_VERSION=26.12.22
RUN apt-get update && apt-get install -y --no-install-recommends curl unzip ca-certificates && rm -rf /var/lib/apt/lists/*
RUN set -eux; \
    case "$TARGETARCH" in \
      amd64) archive=Xray-linux-64.zip; expected=70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e ;; \
      arm64) archive=Xray-linux-arm64-v8a.zip; expected=8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6 ;; \
      *) echo "Unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fL --retry 3 "https://github.com/XTLS/Xray-core/releases/download/v${XRAY_VERSION}/${archive}" -o /tmp/xray.zip; \
    echo "$expected  /tmp/xray.zip" | sha256sum -c -; \
    unzip -p /tmp/xray.zip xray > /usr/local/bin/xray; chmod 755 /usr/local/bin/xray

FROM python:3.12-slim
COPY --from=xray /usr/local/bin/xray /usr/local/bin/xray
WORKDIR /app
COPY app.py dashboard_auth.py sharing.py gateway.py xray_profiles.py service.py lan_preview.py lab_app.py lab_index.html index.html docker-entrypoint.py ./
COPY cloud/style.css cloud/orbit.svg ./cloud/
RUN chmod -R a+rX /app && groupadd -g 10001 gateway && useradd -u 10001 -g gateway -d /data gateway
USER gateway
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
ENTRYPOINT ["python", "docker-entrypoint.py"]
