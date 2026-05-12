# Build stage
FROM golang:1.24-alpine AS builder
RUN apk add --no-cache git ca-certificates

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -a -installsuffix cgo -o /mock-agent ./control-plane/cmd/mock-agent

# Runtime stage
FROM gcr.io/distroless/static:nonroot
COPY --from=builder /mock-agent /mock-agent
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
ENTRYPOINT ["/mock-agent"]
