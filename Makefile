GO ?= go
BIN ?= bin/pgbouncer-probe
COMPOSE ?= docker compose -f lab/docker-compose.yml
PKG := github.com/MohamedBenTaher/pgbouncer-probe/internal/buildinfo
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo 0.1.0)
COMMIT ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo none)
DATE ?= $(shell date -u +%Y-%m-%dT%H:%M:%SZ)
LDFLAGS ?= -X $(PKG).Version=$(VERSION) -X $(PKG).Commit=$(COMMIT) -X $(PKG).Date=$(DATE)

LEFT_DSN ?= postgres://admin:admin-staging@127.0.0.1:6432/pgbouncer?sslmode=disable
RIGHT_DSN ?= postgres://admin:admin-staging@127.0.0.1:6433/pgbouncer?sslmode=disable

.PHONY: build test vet lint-lab lab-up lab-down lab-wait demo clean

build:
	$(GO) build -ldflags "$(LDFLAGS)" -o $(BIN) ./cmd/pgbouncer-probe

test:
	$(GO) test -race ./...

vet:
	$(GO) vet ./...

lint-lab: build
	$(BIN) lint --config lab/config/pgbouncer.ini --auth-file lab/config/userlist.txt --hba-file lab/config/pg_hba.conf --version 1.26.1

lab-up:
	$(COMPOSE) up -d --build
	@# Some nested/cloud kernels enable bridge netfilter and then drop ICC.
	-@sysctl -n net.bridge.bridge-nf-call-iptables 2>/dev/null | grep -qx 1 && \
		sudo -n sysctl -w net.bridge.bridge-nf-call-iptables=0 >/dev/null 2>&1 || true

lab-down:
	$(COMPOSE) down -v

lab-wait:
	@echo "waiting for lab postgres and pgbouncer..."
	@for i in $$(seq 1 60); do \
		$(COMPOSE) exec -T postgres pg_isready -U postgres >/dev/null 2>&1 && \
		$(COMPOSE) exec -T pgbouncer-1261 pgbouncer --version >/dev/null 2>&1 && \
		$(COMPOSE) exec -T pgbouncer-1262 pgbouncer --version >/dev/null 2>&1 && \
		exit 0; \
		sleep 2; \
	done; \
	echo "lab did not become ready"; $(COMPOSE) ps; $(COMPOSE) logs; exit 1

demo: build lab-up lab-wait
	$(BIN) compare \
		--left-dsn "$(LEFT_DSN)" \
		--right-dsn "$(RIGHT_DSN)" \
		--config lab/config/pgbouncer.ini \
		--auth-file lab/config/userlist.txt \
		--hba-file lab/config/pg_hba.conf \
		--mode probe \
		--i-understand-staging-only \
		--expired-user expireduser \
		--passwordless-user nopwuser

clean:
	rm -rf bin
	$(COMPOSE) down -v --remove-orphans || true
