.PHONY: all dev dev-up dev-down dev-local-llm proto build test lint clean kind-up kind-down helm-install \
        trigger-imds-ssrf trigger-event-stream trigger-xz-staged trigger-lottie-cdn \
        trigger-reverse-shell trigger-credential-exfil corpus-all smoke-live \
        ast-test safe-pin-test forensics-test slm-test docs-build docs-dev \
        build-saas test-saas

all: proto build

# ---------------------------------------------------------------------------
# Development environment
# ---------------------------------------------------------------------------
dev: dev-up proto build
	@echo "==> Sentinel dev environment is up"
	@echo "    Dashboard:  http://localhost:3000"
	@echo "    Control Plane gRPC: localhost:50051"
	@echo "    Control Plane REST: http://localhost:8080"
	@echo "    SaaS CP REST:       http://localhost:8083"
	@echo "    Postgres:   localhost:5432"

dev-up:
	docker compose -f docker-compose.dev.yml up -d --build

dev-down:
	docker compose -f docker-compose.dev.yml down -v

# ---------------------------------------------------------------------------
# Local-LLM dev: route Tier-1 (slm-service) and Tier-2 (forensics) at
# LM Studio on the host. Requires LM Studio's local server enabled on
# port 1234 with both models loaded.
# ---------------------------------------------------------------------------
LMSTUDIO_HOST ?= host.docker.internal
LMSTUDIO_PORT ?= 1234
FORENSICS_MODEL ?= qwen2.5-coder-7b-instruct
SLM_OPENAI_MODEL ?= phi-3.5-mini-instruct

dev-local-llm:
	@echo "==> Sentinel local-LLM dev: LM Studio as Tier-1 + Tier-2 backend"
	@echo "    LM Studio:        http://localhost:$(LMSTUDIO_PORT)  (must be running on host)"
	@echo "    Tier-2 model:     $(FORENSICS_MODEL)"
	@echo "    Tier-1 model:     $(SLM_OPENAI_MODEL)"
	@ANTHROPIC_BASE_URL="http://$(LMSTUDIO_HOST):$(LMSTUDIO_PORT)" \
	 ANTHROPIC_API_KEY=lm-studio \
	 FORENSICS_MODEL="$(FORENSICS_MODEL)" \
	 SLM_BACKEND=openai_compat \
	 SLM_OPENAI_BASE_URL="http://$(LMSTUDIO_HOST):$(LMSTUDIO_PORT)/v1" \
	 SLM_OPENAI_MODEL="$(SLM_OPENAI_MODEL)" \
	 docker compose -f docker-compose.dev.yml up -d --build
	@echo
	@echo "==> Stack up. Quick health:"
	@echo "    curl http://localhost:8082/healthz   # forensics"
	@echo "    curl http://localhost:8084/healthz   # slm-service"
	@echo "    open http://localhost:3000           # dashboard"

# ---------------------------------------------------------------------------
# Protobuf generation
# ---------------------------------------------------------------------------
proto: proto-go proto-rust

proto-go:
	@echo "==> Generating Go protobufs..."
	@mkdir -p control-plane/gen
	protoc \
		--go_out=control-plane/gen --go_opt=paths=source_relative \
		--go-grpc_out=control-plane/gen --go-grpc_opt=paths=source_relative \
		-I proto \
		proto/sentinel/v1/*.proto

proto-rust:
	@echo "==> Generating Rust protobufs..."
	cd agent && cargo build --features generate-proto 2>/dev/null || true

# ---------------------------------------------------------------------------
# Build
# ---------------------------------------------------------------------------
build: build-agent build-control-plane build-dashboard build-saas

build-agent:
	@echo "==> Building Rust eBPF agent..."
	cd agent && cargo build --release

build-control-plane:
	@echo "==> Building Go control plane..."
	go build -o control-plane/bin/server ./control-plane/cmd/server
	go build -o control-plane/bin/fake-event ./control-plane/cmd/fake-event
	go build -o control-plane/bin/mock-agent ./control-plane/cmd/mock-agent

build-dashboard:
	@echo "==> Building Next.js dashboard..."
	cd dashboard && pnpm build

build-saas:
	@echo "==> Building SaaS control plane..."
	cd saas-control-plane && go build -o bin/server ./cmd/server

build-slm:
	@echo "==> Building Tier-1 SLM service image..."
	cd slm-service && docker build -t sentinel-slm .

# ---------------------------------------------------------------------------
# Test
# ---------------------------------------------------------------------------
test: test-agent test-control-plane test-dashboard test-saas

test-agent:
	cd agent && cargo test

test-control-plane:
	go test ./control-plane/...

test-dashboard:
	cd dashboard && pnpm test

test-saas:
	cd saas-control-plane && go test ./...

# ---------------------------------------------------------------------------
# Lint
# ---------------------------------------------------------------------------
lint: lint-agent lint-control-plane lint-dashboard

lint-agent:
	cd agent && cargo clippy -- -D warnings

lint-control-plane:
	golangci-lint run ./control-plane/...

lint-dashboard:
	cd dashboard && pnpm lint

# ---------------------------------------------------------------------------
# Kubernetes / Helm
# ---------------------------------------------------------------------------
kind-up:
	@echo "==> Creating kind cluster..."
	./scripts/kind-bootstrap.sh

kind-down:
	kind delete cluster --name sentinel

helm-install:
	@echo "==> Installing Sentinel via Helm..."
	helm upgrade --install sentinel ./charts/sentinel \
		--namespace sentinel --create-namespace \
		--set controlPlane.image.tag=dev \
		--set agent.image.tag=dev

helm-uninstall:
	helm uninstall sentinel --namespace sentinel

# ---------------------------------------------------------------------------
# Cleanup
# ---------------------------------------------------------------------------
clean:
	cd agent && cargo clean
	rm -rf control-plane/bin
	rm -rf dashboard/.next dashboard/node_modules
	cd control-plane && go clean -cache

# ---------------------------------------------------------------------------
# Fake event injection (Week 1 gate)
# ---------------------------------------------------------------------------
inject-fake-event:
	@echo "==> Injecting fake event into control plane..."
	go run ./control-plane/cmd/fake-event

# ---------------------------------------------------------------------------
# Week 2 gate — IMDS SSRF end-to-end test
# ---------------------------------------------------------------------------
week2-gate:
	@echo "==> Week 2 Gate: IMDS SSRF detection test"
	@echo "    1. Ensure dev stack is running: make dev-up"
	@echo "    2. Trigger SSRF + emit telemetry + verify alert"
	go run ./control-plane/cmd/mock-agent

week2-gate-docker:
	@echo "==> Week 2 Gate (Docker): Running mock-agent against compose stack..."
	docker compose -f docker-compose.dev.yml --profile test run --rm mock-agent

# ---------------------------------------------------------------------------
# Attack corpus triggers (Week 7) — all sinks are 127.0.0.1 / RFC 5737.
# ---------------------------------------------------------------------------
trigger-imds-ssrf:
	@echo "==> Triggering IMDS SSRF reproduction..."
	curl -fsS -X POST http://localhost:8001/trigger-ssrf | sed -e 's/^/   /'

trigger-event-stream:
	@echo "==> Triggering event-stream-style hidden import..."
	cd corpus/event-stream-hidden-import && SNEAKY_TRIGGER=1 node index.js

trigger-xz-staged:
	@echo "==> Triggering xz-style staged-backdoor structural hash check..."
	cd corpus/xz-staged-backdoor && python3 compute_hashes.py || true

trigger-lottie-cdn:
	@echo "==> Triggering lottie-player-style CDN crypto-steal..."
	cd corpus/lottie-cdn-crypto-steal && node dist/bundle.js

trigger-reverse-shell:
	@echo "==> Triggering reverse-shell prologue (target=192.0.2.10:9999)..."
	cd corpus/reverse-shell-prologue && python3 trigger.py

trigger-credential-exfil:
	@echo "==> Triggering credential exfil (target=192.0.2.20:9999)..."
	cd corpus/credential-exfil-s3 && python3 exfil.py

corpus-all: trigger-imds-ssrf trigger-event-stream trigger-xz-staged trigger-lottie-cdn \
            trigger-reverse-shell trigger-credential-exfil
	@echo "==> corpus reproductions complete"

# ---------------------------------------------------------------------------
# Live-API smoke harness — exercises every integration whose env var is set.
# Missing keys produce SKIPs; only present-key check failures exit non-zero.
# ---------------------------------------------------------------------------
smoke-live:
	@bash scripts/smoke-live.sh $(filter-out $@,$(MAKECMDGOALS))

# ---------------------------------------------------------------------------
# Per-component test shortcuts (Agent DELTA components)
# ---------------------------------------------------------------------------
ast-test:
	cd ast-engine && go test ./...

safe-pin-test:
	cd safe-pin-bot && pnpm test

forensics-test:
	cd forensics && pytest

slm-test:
	cd slm-service && pytest

# ---------------------------------------------------------------------------
# Docs site
# ---------------------------------------------------------------------------
docs-dev:
	cd docs && pnpm start

docs-build:
	cd docs && pnpm build
