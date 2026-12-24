# security-platform-toolchain Makefile
# Local overrides (never committed): create Makefile.local with your personal
# REGISTRY, TAG, DATA_DIR, etc.
-include Makefile.local

REGISTRY   ?= registry.internal/security-platform
TAG        ?= latest
TOOLS_BASE_IMAGE ?= $(REGISTRY)/spt-tools-base:$(TAG)
# A folder with the site's .repo files, for the images that install Rocky packages. Empty: the public mirrors.
SITE_REPOS ?=
SITE_REPOS_ARG = $(if $(SITE_REPOS),--build-context site-repos="$(SITE_REPOS)")
# The core-python wheels for the search image. "make search" fetches them when this folder does not exist.
SEARCH_WHEELS ?= data-bundles/sources/python-wheels/search/core-python
# The Ghidra reader is not here: its build first checks and stages Ghidra. See docs/tasks/ghidra-reader.md.
IMAGES     := tools-base frontend-browser frontend-node-toolchain native-rocky8 qa-native qa-protocol scanners search
GIT_REVISION ?= $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || date +%s)
BUILD_CREATED ?= $(shell date -u -d "@$(SOURCE_DATE_EPOCH)" '+%Y-%m-%dT%H:%M:%SZ' 2>/dev/null || date -u '+%Y-%m-%dT%H:%M:%SZ')
SPT_SCHEMA_VERSION ?= 1.0.0
OCI_SOURCE ?= https://github.com/JonSmithTLT/security-platform-toolchain
OCI_LICENSE ?= MIT
OCI_LABEL_ARGS = \
    --label org.opencontainers.image.source="$(OCI_SOURCE)" \
    --label org.opencontainers.image.revision="$(GIT_REVISION)" \
    --label org.opencontainers.image.version="$(TAG)" \
    --label org.opencontainers.image.created="$(BUILD_CREATED)" \
    --label org.opencontainers.image.licenses="$(OCI_LICENSE)" \
    --label org.security-platform-toolchain.schema-version="$(SPT_SCHEMA_VERSION)"
COMMA := ,
REGISTRY_CACHE ?= 0
REGISTRY_CACHE_REF_PREFIX ?= $(REGISTRY)/spt-build-cache
# 1: run every step again, so that an image gets the packages of today.
NO_CACHE ?= 0
DOCKER_CACHE_ARGS = $(if $(filter 1,$(REGISTRY_CACHE)),--cache-from type=registry$(COMMA)ref=$(REGISTRY_CACHE_REF_PREFIX)-$@:$(TAG) --cache-to type=registry$(COMMA)ref=$(REGISTRY_CACHE_REF_PREFIX)-$@:$(TAG)$(COMMA)mode=max,)
DOCKER_BUILD = $(if $(filter 1,$(REGISTRY_CACHE)),docker buildx build --load $(OCI_LABEL_ARGS) $(DOCKER_CACHE_ARGS),docker build $(OCI_LABEL_ARGS))$(if $(filter 1,$(NO_CACHE)), --no-cache)

PACK_ARGS           ?=
DATA_DIR            ?= data-bundles/sources
FRONTEND_NODE_IMAGE    ?= $(REGISTRY)/spt-frontend-node-toolchain:$(TAG)

.PHONY: help build-all tools-base search scanners native-rocky8 qa-native qa-protocol lint test \
    test-normalizers functional-smoke python-wheel-locks python-wheel-locks-check frontend-npm-fetch \
    frontend-node-toolchain frontend-browser frontend-npm-smoke frontend-npm-verify image-sizes \
    container-structure-test testing-pack data-fetch data-fetch-grype-db data-fetch-osv

## ── Help ────────────────────────────────────────────────────────────────────

help: ## Show available targets and key variables
	@printf "\nSecurity Platform Toolchain\n"
	@printf "Usage: make [target] [REGISTRY=...] [TAG=...] [DATA_DIR=...]\n\n"
	@printf "Current values: REGISTRY=$(REGISTRY)  TAG=$(TAG)  DATA_DIR=$(DATA_DIR)\n\n"
	@grep -hE '^[a-zA-Z][a-zA-Z0-9 _/-]*:.*?## .*$$' $(MAKEFILE_LIST) \
	    | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-35s\033[0m %s\n", $$1, $$2}' \
	    | sort
	@printf "\n"

## ── Build ───────────────────────────────────────────────────────────────────

build-all: $(IMAGES) ## Build every image except the Ghidra reader (parallel: make -j 4 build-all)

tools-base: ## Build spt-tools-base (Rocky Linux 8)
	$(DOCKER_BUILD) $(SITE_REPOS_ARG) -t $(REGISTRY)/spt-tools-base:$(TAG) -f images/tools-base/Dockerfile .

search: tools-base ## Build spt-search (search servers for agents, Rocky Linux 8)
	@if [ ! -d "$(SEARCH_WHEELS)" ]; then \
	    [ "$(origin SEARCH_WHEELS)" = file ] || { echo "There is no folder $(SEARCH_WHEELS)." >&2; exit 1; }; \
	    mkdir -p "$(dir $(patsubst %/,%,$(dir $(SEARCH_WHEELS))))" \
	        && python3.12 -I -B scripts/fetch_wheelhouse.py --group core-python "$(patsubst %/,%,$(dir $(SEARCH_WHEELS)))"; \
	fi
	$(DOCKER_BUILD) --build-arg BASE_IMAGE=$(TOOLS_BASE_IMAGE) --build-context wheels="$(SEARCH_WHEELS)" \
	    -t $(REGISTRY)/spt-search:$(TAG) -f images/search/Dockerfile .

scanners: tools-base ## Build spt-scanners (Gitleaks, OSV Scanner, Grype and Syft)
	$(DOCKER_BUILD) --build-arg BASE_IMAGE=$(TOOLS_BASE_IMAGE) -t $(REGISTRY)/spt-scanners:$(TAG) -f images/scanners/Dockerfile .

native-rocky8 qa-native qa-protocol: ## Build this image (needs internet)
	$(DOCKER_BUILD) $(SITE_REPOS_ARG) -t $(REGISTRY)/spt-$@:$(TAG) -f images/$@/Dockerfile .

## ── Lint ────────────────────────────────────────────────────────────────────

lint: ## Lint Dockerfiles (hadolint), shell scripts (shellcheck) and schemas
	@echo "==> Linting Dockerfiles with hadolint"
	@hadolint images/*/Dockerfile*
	@echo "==> Linting shell scripts with shellcheck"
	@find common/ -name '*.sh' -exec shellcheck {} +
	@echo "==> Validating JSON schemas"
	@find schemas/ -name '*.json' -exec python3 -c \
	    "import json,sys; json.load(open(sys.argv[1])); print('OK', sys.argv[1])" {} \;
	@echo "Lint passed."

## ── Test ────────────────────────────────────────────────────────────────────

test: ## Run the tests that need no image (first: pip install -r .github/ci/requirements.txt)
	@python3.12 -m pytest -q tests .github/ci/test_contracts.py

test-normalizers: ## Run golden fixture contract tests for result normalizers
	@python3 scripts/test-normalizer-fixtures.py

functional-smoke: ## Run small offline jobs in the scanners and search images
	@bash examples/functional-smoke/run-functional-smoke.sh "$(REGISTRY)" "$(TAG)" "$(DATA_DIR)"

## ── Python packages of the search image ──────────────────────────────────────

python-wheel-locks: ## Resolve the Python packages again and write the lock and checksums (needs internet)
	@python3.12 -I -B scripts/lock_wheels.py --python 3.12

python-wheel-locks-check: ## Check offline that the list of Python packages, its lock and checksums agree
	@python3.12 -I -B scripts/lock_wheels.py --python 3.12 --check

## ── Frontend Node Toolchain (Node 22 / npm cache) ───────────────────────────

FRONTEND_NPM_DIR = $(DATA_DIR)/frontend-npm/node22
FRONTEND_ENGINE ?= docker
export FRONTEND_ENGINE
FRONTEND_BUILD = $(if $(filter docker,$(FRONTEND_ENGINE)),$(DOCKER_BUILD),$(FRONTEND_ENGINE) build $(OCI_LABEL_ARGS))

# A cache can have valid checksums and still belong to an older lockfile.
define check_frontend_cache
test -d "$(FRONTEND_NPM_DIR)/npm-cache" && \
test -s "$(FRONTEND_NPM_DIR)/frontend-npm-manifest.json" && \
test -s "$(FRONTEND_NPM_DIR)/SHA256SUMS" && \
cmp -s requirements/frontend/package.json "$(FRONTEND_NPM_DIR)/package/package.json" && \
cmp -s requirements/frontend/package-lock.json "$(FRONTEND_NPM_DIR)/package/package-lock.json" || \
    { printf 'ERROR: stale or incomplete frontend cache. Run make frontend-npm-fetch DATA_DIR="%s"\n' "$(DATA_DIR)" >&2; exit 2; }
endef

frontend-npm-fetch: ## Populate an offline npm cache from the committed frontend lockfile
	@bash data-bundles/fetch/fetch-frontend-npm-cache.sh "$(DATA_DIR)"

frontend-node-toolchain: ## Build spt-frontend-node-toolchain carrier/toolchain image
	@test -d "$(FRONTEND_NPM_DIR)" || $(MAKE) frontend-npm-fetch DATA_DIR="$(DATA_DIR)"
	@$(check_frontend_cache)
	@if [ "$(abspath $(DATA_DIR))" != "$(abspath data-bundles/sources)" ]; then \
	    printf '==> Staging frontend npm cache from %s into Docker build context\n' "$(DATA_DIR)"; \
	    mkdir -p data-bundles/sources/frontend-npm; \
	    rm -rf data-bundles/sources/frontend-npm/node22; \
	    cp -a "$(DATA_DIR)/frontend-npm/node22" data-bundles/sources/frontend-npm/; \
	fi
	$(FRONTEND_BUILD) $(SITE_REPOS_ARG) \
	    -t $(FRONTEND_NODE_IMAGE) \
	    -f images/frontend-node-toolchain/Dockerfile .

frontend-browser: ## Build spt-frontend-browser, Chromium and Firefox for Playwright on Rocky 8 (needs internet)
	$(FRONTEND_BUILD) $(SITE_REPOS_ARG) \
	    -t $(REGISTRY)/spt-frontend-browser:$(TAG) \
	    -f images/frontend-browser/Dockerfile .

frontend-npm-smoke: ## Offline npm install/import smoke for frontend dependency cache
	@bash examples/frontend-npm-smoke/run-frontend-npm-smoke.sh "$(REGISTRY)" "$(TAG)"

frontend-npm-verify: ## Match both frontend inputs and verify cache checksums
	@$(check_frontend_cache)
	@$(FRONTEND_ENGINE) run --rm --network none \
	    -v "$(abspath $(DATA_DIR))/frontend-npm/node22:/frontend-npm:ro,z" \
	    docker.io/library/busybox \
	    sh -c "cd /frontend-npm && sha256sum -c -s SHA256SUMS && echo 'frontend npm SHA256SUMS OK'"

## ── Inspection ──────────────────────────────────────────────────────────────

image-sizes: ## Print a markdown table of virtual image sizes for all built images
	@printf "| %-42s | %s |\n" "Image" "Size"
	@printf "|%-44s|%s|\n" "$(shell printf -- '-%.0s' {1..43})" "------"
	@for img in $(IMAGES); do \
	    name="$(REGISTRY)/spt-$$img:$(TAG)"; \
	    size=$$(docker images --format "{{.Size}}" "$$name" 2>/dev/null); \
	    [ -n "$$size" ] || size="(not built)"; \
	    printf "| %-42s | %s |\n" "spt-$$img:$(TAG)" "$$size"; \
	done

container-structure-test: ## Validate built image structure via docker inspect
	@python3 scripts/container-structure-test.py \
	    --registry "$(REGISTRY)" \
	    --tag "$(TAG)" \
	    --images "$(IMAGES)" \
	    --out-dir "artifacts/container-structure"

## ── Pack for a machine without internet ─────────────────────────────────────

testing-pack: ## Pack the current images, tools and rebuild inputs for a machine without internet (options in PACK_ARGS)
	@python3.12 -I -B scripts/testing_pack.py $(PACK_ARGS)

## ── Data ────────────────────────────────────────────────────────────────────

data-fetch: data-fetch-grype-db data-fetch-osv ## Fetch the data that the scanners image needs offline

data-fetch-grype-db: ## Fetch the Grype database (about 244 MB, monthly)
	@bash data-bundles/fetch/fetch-grype-db.sh "$(DATA_DIR)"

data-fetch-osv: ## Fetch the OSV database (every ecosystem, or those in OSV_ECOSYSTEMS)
	@bash data-bundles/fetch/fetch-osv-db.sh "$(DATA_DIR)"
