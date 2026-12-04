# The compiler runs on the build machine and cross-compiles (no CGO), so an image for another
# CPU (arm64 laptop to an amd64 box) does not compile under emulation.
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# no .git in the build context: the commit and build time come in as build args (orbit version, /api/orbit/about)
ARG COMMIT=""
ARG BUILT=""
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X github.com/laris-co/orbit-mqtt-oss/orbit/internal/version.Commit=${COMMIT} -X github.com/laris-co/orbit-mqtt-oss/orbit/internal/version.Built=${BUILT}" -o /orbit .

FROM alpine:3.22
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 orbit && mkdir /pb_data /acl && chown orbit /pb_data /acl   # /acl: the ACL file for the broker (ORBIT_ACL_FILE), on a volume both mount
USER orbit
COPY --from=build /orbit /usr/local/bin/orbit
ENV ORBIT_DATA=/pb_data
EXPOSE 8090
ENTRYPOINT ["orbit"]
CMD ["serve", "--http", "0.0.0.0:8090"]
