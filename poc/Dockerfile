FROM i386/debian:trixie

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        netsurf-fb python3 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/poc
COPY exp /opt/poc/exp

CMD ["sleep", "infinity"]
