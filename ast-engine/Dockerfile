FROM golang:1.25-alpine AS builder
WORKDIR /src
COPY go.mod go.sum* ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -o /out/ast-engine ./cmd/server

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/ast-engine /ast-engine
# Distroless can't mkdir at runtime; the binary tolerates a missing
# cache dir as long as AST_CACHE_DIR points somewhere writable.
ENV AST_CACHE_DIR=/tmp/sentinel-ast
EXPOSE 8081
USER nonroot:nonroot
ENTRYPOINT ["/ast-engine"]
