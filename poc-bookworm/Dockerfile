FROM i386/debian:bookworm

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        netsurf-fb python3 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/poc
COPY . /opt/poc

CMD ["sleep", "infinity"]
