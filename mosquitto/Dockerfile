# The broker: mosquitto-go-auth (pinned) with Orbit's config baked in, so no host file is mounted.
#
# go-auth.so is rebuilt from the 3.0.0 source with go-auth-orbit.patch: the "files" backend
# replaces its rules on reload (upstream only adds, so a removed rule stayed allowed until a
# restart), reloads when the ACL file changes, and its no is final for a login the file names
# (upstream asks the next backend, so every refused message cost an HTTP call). It also counts what it refuses and tells Orbit every 10 s (auth_opt_orbit_denied_url). Orbit writes that file (ORBIT_ACL_FILE) so the
# broker answers most ACL questions in its own process instead of asking Orbit over HTTP for
# each message.
FROM --platform=$BUILDPLATFORM golang:1.24-bookworm AS goauth
ARG TARGETARCH
ARG BUILDARCH
# the plugin only needs Mosquitto's headers (2.0 plugin API); broker symbols are resolved when it is loaded
RUN apt-get update && apt-get install -y --no-install-recommends patch mosquitto-dev libmosquitto-dev \
      $( [ "$TARGETARCH" = "$BUILDARCH" ] || { [ "$TARGETARCH" = arm64 ] && echo gcc-aarch64-linux-gnu libc6-dev-arm64-cross || echo gcc-x86-64-linux-gnu libc6-dev-amd64-cross; } ) \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir /mosq-include && cp /usr/include/mosquitto*.h /usr/include/mqtt_protocol.h /mosq-include/
WORKDIR /src
RUN curl -fsSL -o /tmp/go-auth.tgz https://github.com/iegomez/mosquitto-go-auth/archive/refs/tags/3.0.0.tar.gz \
    && echo "2ec2b676afd78c817a90574e08b8ba2425f71b8bc8959a1782545e827f2a7323  /tmp/go-auth.tgz" | sha256sum -c \
    && tar xzf /tmp/go-auth.tgz --strip-components=1
COPY go-auth-orbit.patch /tmp/
# -F0: every hunk must match its context exactly. With fuzz, the "final no" hunk once landed in a
# look-alike loop that exhaust_backend_first does not use, and the build still passed.
RUN patch -p1 -F0 < /tmp/go-auth-orbit.patch \
    && awk '/^func \(b \*Backends\) exhaustBackendsInOrder/{f=1} f&&/FinalNo/{ok=1} f&&/^}/{f=0} END{exit !ok}' backends/backends.go \
    && grep -q 'orbitDenied.note' go-auth.go
RUN --mount=type=cache,target=/root/.cache/go-build --mount=type=cache,target=/go/pkg/mod \
    if [ "$TARGETARCH" != "$BUILDARCH" ]; then export CC=$( [ "$TARGETARCH" = arm64 ] && echo aarch64-linux-gnu-gcc || echo x86_64-linux-gnu-gcc ); fi; \
    export CGO_ENABLED=1 GOOS=linux GOARCH=$TARGETARCH CGO_CFLAGS="-I/mosq-include -fPIC"; \
    go build -buildvcs=false -buildmode=c-archive go-auth.go \
    && CGO_LDFLAGS="-shared -Wl,-unresolved-symbols=ignore-all" go build -buildvcs=false -trimpath -buildmode=c-shared -o /go-auth.so

# 3.0.0-mosquitto_2.0.18
FROM iegomez/mosquitto-go-auth@sha256:138cb22c7846427a158788c5bd90eaaddd4eb5ab58ab571b4369f3b654a286cb
COPY --from=goauth /go-auth.so /mosquitto/go-auth.so
COPY mosquitto.conf /etc/mosquitto/mosquitto.conf
# /mosquitto/data: mosquitto runs as uid 1000; without this, persistence (retained messages, sessions) is never written.
# /mosquitto/acl: the ACL file Orbit (uid 10001) writes on a shared volume; an empty one so the broker starts without it.
RUN mkdir -p /etc/mosquitto/conf.d /etc/mosquitto/certs /mosquitto/data /mosquitto/acl && chown 1000:1000 /mosquitto/data \
    && : > /mosquitto/acl/acl && chown -R 10001 /mosquitto/acl && chmod 755 /mosquitto/acl && chmod 644 /mosquitto/acl/acl
