# Synthetic-service sensor. Defender-owned assets only. Not production-ready.
# Build:  docker build -f deploy/Dockerfile -t ioaax-sensor .
FROM python:3.12-slim

# No third-party dependencies: the sensor is stdlib only.
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

RUN useradd --system --no-create-home --shell /usr/sbin/nologin --uid 10001 sensor
WORKDIR /opt/ioaax
COPY ioaax/ ./ioaax/
COPY schema/ ./schema/

# Unprivileged, and the compose file also sets read_only + cap_drop ALL.
USER 10001:10001

# Manifest and site are mounted read-only at /fabric; logs go to a tmpfs at /var/log/ioaax.
# The sensor key is passed as IOAAX_SENSOR_KEY (hex) by the orchestrator, never baked in.
ENTRYPOINT ["python3", "-c", "import os; from ioaax.sensor import serve; serve('/fabric/manifest.json', '/var/log/ioaax/events.jsonl', host=os.environ.get('SENSOR_HOST','0.0.0.0'), port=int(os.environ.get('SENSOR_PORT','8080')), site_dir='/fabric/site', allow_nonloopback=True)"]
