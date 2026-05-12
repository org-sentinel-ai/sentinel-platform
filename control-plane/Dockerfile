# Build stage
FROM golang:1.24-alpine AS builder
RUN apk add --no-cache git ca-certificates

WORKDIR /src
# Copy root go.mod/go.sum since module is at repo root
COPY go.mod go.sum ./
RUN go mod download

# Copy all source code
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo -o /server ./control-plane/cmd/server

# Runtime stage
FROM gcr.io/distroless/static:nonroot
COPY --from=builder /server /server
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=builder /src/control-plane/migrations /migrations

EXPOSE 50051 8080
ENTRYPOINT ["/server"]
