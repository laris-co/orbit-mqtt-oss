# The broker: mosquitto-go-auth (pinned) with Orbit's config baked in, so no host file is mounted.
FROM iegomez/mosquitto-go-auth@sha256:acd65f8566f22126e3bf3b72fe5bee8a5002ca57695f211b1904013953560c3f
COPY mosquitto.conf /etc/mosquitto/mosquitto.conf
RUN mkdir -p /etc/mosquitto/conf.d /etc/mosquitto/certs /mosquitto/data && chown 1000:1000 /mosquitto/data   # mosquitto runs as uid 1000: without this, persistence (retained messages, sessions) is never written
