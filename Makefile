# Fast checks run everywhere; the security tier needs real user namespaces (see docs/security-tests.md).
GO ?= go

# The real-kernel tests start sessions that copy the caller's environment, so they run in a clean one: a set EDITOR
# opened an editor and hung the run, COLORTERM changed the output. Only variables that are set are passed.
CLEAN_VARS = HOME PATH USER XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS GOFLAGS GOPROXY GOCACHE GOMODCACHE GOTOOLCHAIN ISOLAIT_NEEDS_ENGINE
CLEAN = env -i LANG=C.UTF-8 $(foreach v,$(CLEAN_VARS),$${$(v):+$(v)="$$$(v)"})

.PHONY: all build check test security canary mutations isolation e2e audit-fetch audit-update audit

all: check test

build:
	$(GO) build -o isolait .

# formatting and vet, including the security-tagged files
check:
	@test -z "$$(gofmt -l .)" || { echo "gofmt needed:"; gofmt -l .; exit 1; }
	$(GO) vet ./...
	$(GO) vet -tags security ./...

# fast tier: units, parsers, protocol, plan; no kernel features needed. The DNS parsers read hostile replies and
# queries, so they also get a bounded fuzz run (their seed corpora run in the plain test already).
test:
	$(GO) test -race ./...
	$(GO) test -run='^$$' -fuzz='^FuzzParseQuestion$$' -fuzztime=10s ./internal/netd
	$(GO) test -run='^$$' -fuzz='^FuzzParseAnswer$$' -fuzztime=10s ./internal/netd
	$(GO) test -run='^$$' -fuzz='^FuzzClipboard$$' -fuzztime=10s ./internal/term

# fast tier plus real-kernel tests of the sandbox (user namespaces, bwrap, mounts, cgroups)
security:
	$(CLEAN) $(GO) test -race -tags security -timeout 20m ./...

# only the host-assumption canaries: run these after a kernel, bwrap or systemd upgrade
canary:
	$(CLEAN) $(GO) test -tags security -count=1 -run Canary -v ./internal/canary

# apply every mutation in scripts/mutations.py to a scratch copy and require a test to fail
mutations:
	python3 scripts/mutations.py

# the CI gate over the sandbox's core guarantees; fails if any of its tests was skipped
isolation:
	$(CLEAN) ./scripts/isolation.sh

# the whole user workflow (start, detach, attach, exec, mounts, ports, agent restart, stop) on the real kernel
e2e:
	$(CLEAN) $(GO) test -tags security -count=1 -v -run TestFullWorkflow ./internal/cli

audit-fetch:
	./scripts/audit/fetch.sh

audit-update:
	./scripts/audit/update.sh

audit:
	./scripts/audit/run.sh
