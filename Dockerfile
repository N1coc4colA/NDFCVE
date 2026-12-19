# ---- Build stage ----
FROM rust:1-alpine AS builder

RUN apk add --no-cache musl-dev
RUN rustup target add x86_64-unknown-linux-musl

WORKDIR /build

COPY Cargo.toml Cargo.lock* ./
COPY src ./src

RUN cargo build --release --target x86_64-unknown-linux-musl

# ---- Runtime stage ----
FROM alpine:latest

RUN apk add --no-cache ca-certificates

WORKDIR /app

COPY --from=builder /build/target/x86_64-unknown-linux-musl/release/cve-serv /app/cve-serv
COPY static /app/static
COPY security.txt /app/static/security.txt
COPY robots.txt /app/static/robots.txt
RUN mkdir -p /app/static/.well-known \
    && cp /app/static/security.txt /app/static/.well-known/security.txt \
    && cp /app/static/robots.txt /app/static/.well-known/robots.txt

EXPOSE 80

ENV STATIC_DIR=/app/static
ENV PORT=80

CMD ["/app/cve-serv"]
