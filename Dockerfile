# ---- Build stage ----
FROM golang:1.27.4-alpine AS builder

WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .

# Templates and Pico CSS are embedded, so the binary is all that's needed
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/dnslookup ./cmd/dnslookup

# ---- Runtime stage ----
FROM alpine:3.25

# ca-certificates to check the certificates of DNS over TLS resolvers. A
# fixed numeric user ID, so Kubernetes' runAsNonRoot can verify it.
RUN apk add --no-cache ca-certificates && \
    adduser -D -u 10001 app

WORKDIR /app

COPY --from=builder /out/dnslookup ./dnslookup

USER 10001

ENV PORT=8080
EXPOSE 8080

# The binary checks its own /healthz, so no curl or wget is needed
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["./dnslookup", "-healthcheck"]

ENTRYPOINT ["./dnslookup"]
