# Certificate Guard for Kafka mTLS - build, demonstration and tests.
#
#   make setup      check the tools, build the jars, create the demo PKI and policy (once)
#   make up         start the demo platform and onboard the finance and hr tenants (about 2 minutes)
#   make q1 .. q4   run one question of the demonstration, step by step
#                   AUTO=1 runs without pauses, STEP=3 runs only step 3, STEP=3- runs from step 3 to the end
#   make test       unit tests, then the four questions on a fresh platform with every expected result checked
#   make status     containers, policy version and mode, CRL status, URLs
#   make down       stop the platform (keeps its data)
#   make reset      delete keys, data and policy, then start a fresh platform
#   make clean      stop the platform, delete its data and the build output
#   make obs-up     observation-only examples: PROFILE=both|principal-builder|ssl-engine-factory|native CP=7.9.11|8.4.1
#   make obs-test   their acceptance tests; make obs-bench their overhead measurements (examples/certificate-observability)
SHELL     := /bin/bash
ROOT      := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
DEMO      := $(ROOT)/demo
EXT       := $(DEMO)/ext
OBS_EXT   := $(DEMO)/ext-observability
OBS       := $(ROOT)/examples/certificate-observability
MVN_IMAGE := maven:3.9.11-eclipse-temurin-17

# On macOS, use a JDK 17 for Maven when JAVA_HOME is not set.
ifneq ($(wildcard /usr/libexec/java_home),)
  JAVA_HOME ?= $(shell /usr/libexec/java_home -v 17 2>/dev/null)
  export JAVA_HOME
endif

# Maven runs locally when it uses a JDK 17 or later, otherwise in a Maven container.
define mvn
	if command -v mvn >/dev/null && mvn -v 2>/dev/null | grep -qE 'Java version: (1[7-9]|[2-9][0-9])'; then \
	  cd "$(ROOT)/java" && mvn -B -ntp -q $(1); \
	else \
	  docker run --rm -v "$(ROOT)/java":/src -v "$$HOME/.m2":/root/.m2 -w /src $(MVN_IMAGE) mvn -B -ntp -q $(1); \
	fi
endef

.PHONY: setup preflight build unit-test pki up down reset status q1 q2 q3 q4 test acceptance clean obs-up obs-test obs-bench

setup: preflight build pki

preflight:
	@command -v docker >/dev/null || { echo "Docker is required"; exit 1; }
	@docker compose version >/dev/null 2>&1 || { echo "Docker Compose v2 is required"; exit 1; }
	@command -v jq >/dev/null || { echo "jq is required"; exit 1; }
	@command -v python3 >/dev/null || { echo "python3 is required"; exit 1; }
	@command -v keytool >/dev/null || { echo "keytool (from any JDK) is required"; exit 1; }
	@{ /opt/homebrew/opt/openssl@3/bin/openssl version 2>/dev/null || openssl version; } | grep -q "OpenSSL 3" \
	  || { echo "OpenSSL 3 is required"; exit 1; }
	@echo "preflight ok"

build:
	@$(call mvn,package -DskipTests)
	@mkdir -p "$(EXT)/tools" && rm -f "$(EXT)"/*.jar "$(EXT)"/tools/*
	@cp java/certguard-broker/target/certguard-broker-*.jar "$(EXT)/"
	@cp java/certguard-inventory/target/certguard-inventory.jar java/demo-client/target/demo-client.jar \
	    demo/tools/live_format.py "$(EXT)/tools/"
	@mkdir -p "$(OBS_EXT)" && rm -f "$(OBS_EXT)"/*.jar
	@cp examples/certificate-observability/target/certguard-observability-*.jar "$(OBS_EXT)/"
	@echo "built: $$(cd "$(EXT)" && ls *.jar tools/*.jar | tr '\n' ' ')$$(cd "$(OBS_EXT)" && ls *.jar)"

unit-test:
	@$(call mvn,test)
	@cat java/*/target/surefire-reports/*.txt examples/*/target/surefire-reports/*.txt | awk '/Tests run/ {t+=$$3; f+=$$5; e+=$$7} END {printf "unit tests: %d run, %d failures, %d errors\n", t, f, e}'

pki:
	@cd "$(DEMO)" && pki/scripts/generate-demo.sh >/dev/null && \
	  echo "PKI ready: $$(ls state/pki/certs | wc -l | tr -d ' ') certificates, secrets per host in demo/state/secrets/"
	@mkdir -p "$(DEMO)"/state/logs/{broker01,broker02,controller}
	@cd "$(DEMO)" && { [ -f state/policy/policy.json ] || bin/policy init >/dev/null; }
	@echo "policy ready: demo/state/policy/policy.yaml"

up:
	@cd "$(DEMO)" && bin/dc up -d --quiet-pull >/dev/null 2>state/up.log || { cat state/up.log; exit 1; }
	@cd "$(DEMO)" && bin/wait-ready 240
	@cd "$(DEMO)" && bin/onboard config/tenants/finance.yaml && bin/onboard config/tenants/hr.yaml
	@echo; cd "$(DEMO)" && bin/status

down:
	@cd "$(DEMO)" && bin/dc down

reset:
	@cd "$(DEMO)" && { bin/dc down -v --remove-orphans >/dev/null 2>&1 || true; }
	@rm -rf "$(DEMO)/state"
	@$(MAKE) --no-print-directory pki up

status:
	@cd "$(DEMO)" && bin/status

q1: ; @demo/q1-old-certificate.sh $(STEP)
q2: ; @demo/q2-broker-certificate.sh $(STEP)
q3: ; @demo/q3-duplicate-cn.sh $(STEP)
q4: ; @demo/q4-certificate-inventory.sh $(STEP)

test: unit-test acceptance

# The acceptance guide, executed: a fresh platform, then Q1 to Q4 without pauses, every expected result checked.
acceptance:
	@$(MAKE) --no-print-directory reset
	@demo/bin/acceptance

# Observation-only examples (examples/certificate-observability): PROFILE=both|principal-builder|ssl-engine-factory|native,
# CP=7.9.11|8.4.1. The Kafka nodes are recreated with the selected profile; the inventory and its data are kept.
PROFILE ?= both
CP      ?= 7.9.11
obs-up:
	@$(OBS)/tests/profile.sh $(PROFILE) $(CP)

obs-test:
	@$(OBS)/tests/acceptance.sh $(CP)

obs-bench:
	@$(OBS)/tests/benchmark.sh $(CP)

clean:
	@cd "$(DEMO)" && { bin/dc down -v --remove-orphans >/dev/null 2>&1 || true; }
	@rm -rf "$(DEMO)/state" "$(EXT)" "$(OBS_EXT)"
	@$(call mvn,clean)
