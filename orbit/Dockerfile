FROM golang:1.27-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /orbit .

FROM alpine:3.22
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 orbit && mkdir /pb_data && chown orbit /pb_data
USER orbit
COPY --from=build /orbit /usr/local/bin/orbit
ENV ORBIT_DATA=/pb_data
EXPOSE 8090
ENTRYPOINT ["orbit"]
CMD ["serve", "--http", "0.0.0.0:8090"]
