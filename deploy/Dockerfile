FROM golang:1.26-alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/termshare ./cmd/termshare

FROM alpine:3.21
RUN adduser -D -H -s /sbin/nologin termshare && mkdir -p /data && chown termshare:termshare /data
USER termshare
WORKDIR /data
COPY --from=builder /out/termshare /usr/local/bin/termshare
EXPOSE 2222
ENTRYPOINT ["/usr/local/bin/termshare", "server"]
CMD ["--listen", ":2222", "--host-key", "/data/termshare_host_ed25519"]
