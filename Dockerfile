FROM golang:1.25-bookworm AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/g1-heartbeat ./cmd/g1-heartbeat \
    && mkdir -p /data && chown 65532:65532 /data

FROM scratch
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder --chown=65532:65532 /data /data
COPY --from=builder /out/g1-heartbeat /usr/local/bin/g1-heartbeat
USER 65532:65532
VOLUME ["/data"]
EXPOSE 8080
ENV G1_LISTEN_ADDR=":8080" \
    G1_DB_PATH="/data" \
    G1_PROFILE="core" \
    G1_ENABLE_DEMO_BOOTSTRAP="false"
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["/usr/local/bin/g1-heartbeat", "status", "--url", "http://127.0.0.1:8080"]
ENTRYPOINT ["/usr/local/bin/g1-heartbeat"]
CMD ["serve", "--key", "/data/signing-key.pem"]
