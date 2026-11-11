FROM golang:alpine AS builder
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/verdict-server ./cmd/server && \
    CGO_ENABLED=0 GOOS=linux go build -o /out/verdict-worker ./cmd/worker

FROM alpine:3.20 AS api
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=builder /out/verdict-server /app/verdict-server
COPY --from=builder /src/web /app/web
EXPOSE 8080 50051
ENTRYPOINT ["/app/verdict-server"]

FROM alpine:3.20 AS worker
RUN apk add --no-cache ca-certificates
WORKDIR /app
COPY --from=builder /out/verdict-worker /app/verdict-worker
ENTRYPOINT ["/app/verdict-worker"]
