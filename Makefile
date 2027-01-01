# security-platform-toolchain Makefile
# Local overrides (never committed): create Makefile.local with your personal
# REGISTRY, TAG, DATA_DIR, etc.
-include Makefile.local

REGISTRY   ?= registry.internal/security-platform
TAG        ?= latest
# The base of every image, and what two images share on top of it.
TOOLS_BASE_IMAGE ?= $(REGISTRY)/spt-tools-base:$(TAG)
COMPILERS_IMAGE  ?= $(REGISTRY)/spt-compilers:$(TAG)
NODE_IMAGE       ?= $(REGISTRY)/spt-node:$(TAG)
# A folder with the site's .repo files, for the images that install Rocky packages. Empty: the public mirrors.
SITE_REPOS ?=
SITE_REPOS_ARG = $(if $(SITE_REPOS),--build-context site-repos="$(SITE_REPOS)")
# A folder with aflpp.tar.gz, for the two images with AFL++. Empty: the build downloads it.
AFLPP_SOURCE ?=
AFLPP_SOURCE_ARG = $(if $(AFLPP_SOURCE),--build-context aflpp-source="$(AFLPP_SOURCE)")
# The core-python wheels for the search image, one folder for each version of their list. "make search" fetches them
# when this folder does not exist.
SEARCH_WHEELS ?= data-bundles/sources/python-wheels/search-$(shell sha256sum requirements/py312-wheels.sha256 | cut -c1-16)/core-python
# The Ghidra reader is not here: its build first checks and stages Ghidra. See docs/tasks/ghidra-reader.md.
IMAGES     := tools-base frontend native-rocky8 qa-native qa-protocol scanners search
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
READER_PROFILE      ?= catalog/versions/ghidra-reader.json
# docker or podman, for the frontend image only.
FRONTEND_ENGINE        ?= docker
export FRONTEND_ENGINE
# no: leave Chromium and Firefox out. That build gets a tag of its own, and never the names of the release.
BROWSERS               ?= yes
FRONTEND_OLD_NAMES     := frontend-node-toolchain frontend-browser
# FRONTEND_NODE_IMAGE is the name that this setting had before 2.2.1.
FRONTEND_IMAGE         ?= $(or $(FRONTEND_NODE_IMAGE),$(REGISTRY)/spt-frontend:$(FRONTEND_TAG))
FRONTEND_TAG            = $(TAG)$(if $(filter no,$(BROWSERS)),-no-browsers)
FRONTEND_KIND           = --build-arg SPT_VERSION=$(FRONTEND_TAG) -t $(FRONTEND_IMAGE) $(if $(filter no,$(BROWSERS)),\
    --target no-browsers --label org.opencontainers.image.version="$(FRONTEND_TAG)",\
    $(foreach old,$(FRONTEND_OLD_NAMES),-t $(REGISTRY)/spt-$(old):$(TAG)))

.PHONY: help check build-all tools-base compilers node search scanners native-rocky8 qa-native qa-protocol ghidra-reader lint test \
    test-normalizers functional-smoke python-wheel-locks python-wheel-locks-check frontend-npm-fetch \
    frontend frontend-node-toolchain frontend-browser frontend-npm-smoke frontend-npm-verify image-sizes \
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

build-all: $(IMAGES) ## Build every image except the Ghidra reader, which needs Python 3.12 (parallel: make -j 4 build-all)

ifneq ($(filter build-all,$(MAKECMDGOALS)),)
ifneq ($(filter-out docker,$(FRONTEND_ENGINE)),)
$(error build-all needs Docker. Build the frontend image by itself with FRONTEND_ENGINE=$(FRONTEND_ENGINE))
endif
endif

# The second name that `spt images --name` gave the images goes to the new one too.
FOLLOW = @[ "$(REGISTRY):$(TAG)" != registry.internal/security-platform:latest ] || [ ! -f "$$HOME/.config/spt/image-name.json" ] \
    || python3.12 -I -B scripts/spt_version.py follow || true

tools-base: ## Build spt-tools-base, the Rocky Linux 8 base of every image
	$(BASE_BUILD) $(SITE_REPOS_ARG) -t $(REGISTRY)/spt-tools-base:$(TAG) -f images/tools-base/Dockerfile .
	$(FOLLOW)

search: tools-base ## Build spt-search (search servers for agents, Rocky Linux 8)
	@if [ ! -d "$(SEARCH_WHEELS)" ]; then \
	    [ "$(origin SEARCH_WHEELS)" = file ] || { echo "There is no folder $(SEARCH_WHEELS)." >&2; exit 1; }; \
	    mkdir -p "$(dir $(patsubst %/,%,$(dir $(SEARCH_WHEELS))))" \
	        && python3.12 -I -B scripts/fetch_wheelhouse.py --group core-python "$(patsubst %/,%,$(dir $(SEARCH_WHEELS)))"; \
	fi
	$(DOCKER_BUILD) --build-arg BASE_IMAGE=$(TOOLS_BASE_IMAGE) --build-context wheels="$(SEARCH_WHEELS)" \
	    -t $(REGISTRY)/spt-search:$(TAG) -f images/search/Dockerfile .
	$(FOLLOW)

scanners: tools-base ## Build spt-scanners (Gitleaks, OSV Scanner, Grype and Syft)
	$(DOCKER_BUILD) --build-arg BASE_IMAGE=$(TOOLS_BASE_IMAGE) -t $(REGISTRY)/spt-scanners:$(TAG) -f images/scanners/Dockerfile .
	$(FOLLOW)

compilers: tools-base ## Build spt-compilers, which native-rocky8 and qa-native start from
node: tools-base ## Build spt-node, which the frontend image starts from
compilers: SHARED = $(COMPILERS_IMAGE)
node: SHARED = $(NODE_IMAGE)
# Only the frontend image can be built with another engine. Its base then has to be there too.
BASE_BUILD = $(DOCKER_BUILD)
node: BASE_BUILD = $(FRONTEND_BUILD)
compilers node:
	$(BASE_BUILD) $(SITE_REPOS_ARG) --build-arg BASE_IMAGE=$(TOOLS_BASE_IMAGE) \
	    -t $(SHARED) -f images/tools-base/Dockerfile.$@ .
	$(FOLLOW)

native-rocky8: compilers ## Build spt-native-rocky8, to build and check C and C++ (needs internet)
qa-native: compilers ## Build spt-qa-native, to fuzz programs (needs internet)
native-rocky8 qa-native:
	$(DOCKER_BUILD) $(SITE_REPOS_ARG) $(AFLPP_SOURCE_ARG) --build-arg COMPILERS_IMAGE=$(COMPILERS_IMAGE) \
	    -t $(REGISTRY)/spt-$@:$(TAG) -f images/$@/Dockerfile .
	$(FOLLOW)

qa-protocol: tools-base ## Build spt-qa-protocol, to fuzz network protocols (needs internet)
	$(DOCKER_BUILD) $(SITE_REPOS_ARG) --build-arg BASE_IMAGE=$(TOOLS_BASE_IMAGE) \
	    -t $(REGISTRY)/spt-$@:$(TAG) -f images/$@/Dockerfile .
	$(FOLLOW)

# The downloads stay, one folder for each profile. A later build checks them again and needs no download.
# The wheels are for Python 3.12, and pip picks them with the Python that runs it.
READER_FOLDER = $(DATA_DIR)/ghidra-reader
READER_INPUTS = $(READER_FOLDER)/$(shell sha256sum "$(READER_PROFILE)" | cut -c1-16)
READER_BUILT = $(READER_INPUTS).$(TAG).json
ghidra-reader: tools-base ## Build spt-ghidra-reader (needs internet and Python 3.12)
	@test -f "$(READER_PROFILE)" || { echo "No such profile: $(READER_PROFILE)" >&2; exit 1; }
	@command -v python3.12 > /dev/null || { echo "This build needs python3.12" >&2; exit 1; }
	mkdir -p "$(READER_FOLDER)"
	python3.12 -B -m commands.ghidra_reader.profile --profile "$(READER_PROFILE)" \
	    $$(test -d "$(READER_INPUTS)" && echo check || echo fetch) "$(READER_INPUTS)" > /dev/null \
	    || { echo "If a kept download is damaged, delete $(READER_INPUTS) and try again" >&2; exit 1; }
	python3.12 -B -m commands.ghidra_reader.build --engine docker --profile "$(READER_PROFILE)" \
	    --base-image $(TOOLS_BASE_IMAGE) --spt-version "$(TAG)" "$(READER_INPUTS)" > "$(READER_BUILT)"
	docker tag "$$(python3.12 -c 'import json, sys; print(json.load(sys.stdin)["tag"])' < "$(READER_BUILT)")" \
	    $(REGISTRY)/spt-ghidra-reader:$(TAG)
	$(FOLLOW)

## ── Lint ────────────────────────────────────────────────────────────────────

lint: ## Lint Dockerfiles (hadolint), shell scripts (shellcheck) and schemas
	@echo "==> Linting Dockerfiles with hadolint"
	@hadolint --failure-threshold error images/*/Dockerfile*
	@echo "==> Linting shell scripts with shellcheck"
	@git ls-files -z -- '*.sh' | xargs -0 shellcheck --norc --severity=error
	@echo "==> Validating JSON schemas"
	@find schemas/ -name '*.json' -exec python3 -c \
	    "import json,sys; json.load(open(sys.argv[1])); print('OK', sys.argv[1])" {} \;
	@echo "Lint passed."

## ── Test ────────────────────────────────────────────────────────────────────

check: ## Find common mistakes before a push, in about two minutes
	@python3.12 -B .github/ci/before_push.py

test: ## Run the tests that need no image (first: pip install -r .github/ci/requirements.txt)
	@python3.12 -B .github/ci/run_tests.py

test-normalizers: ## Run golden fixture contract tests for result normalizers
	@python3 tests/normalizer_fixtures.py

functional-smoke: ## Run small offline jobs in the scanners and search images
	@bash tests/containers/functional-smoke/run-functional-smoke.sh "$(REGISTRY)" "$(TAG)" "$(DATA_DIR)"

## ── Python packages of the search image ──────────────────────────────────────

python-wheel-locks: ## Resolve the Python packages again and write the lock and checksums (needs internet)
	@python3.12 -I -B scripts/lock_wheels.py --python 3.12

python-wheel-locks-check: ## Check offline that the list of Python packages, its lock and checksums agree
	@python3.12 -I -B scripts/lock_wheels.py --python 3.12 --check

## ── Frontend image ──────────────────────────────────────────────────────────

FRONTEND_NPM_DIR = $(DATA_DIR)/frontend-npm/node22
FRONTEND_BUILD = $(if $(filter docker,$(FRONTEND_ENGINE)),$(DOCKER_BUILD),$(FRONTEND_ENGINE) build $(OCI_LABEL_ARGS))

# A cache can have valid checksums and still belong to an older lockfile.
define check_frontend_cache
test -d "$(FRONTEND_NPM_DIR)/npm-cache" && \
test -s "$(FRONTEND_NPM_DIR)/frontend-npm-manifest.json" && \
test -s "$(FRONTEND_NPM_DIR)/SHA256SUMS" && \
cmp -s requirements/frontend/package.json "$(FRONTEND_NPM_DIR)/package/package.json" && \
cmp -s requirements/frontend/package-lock.json "$(FRONTEND_NPM_DIR)/package/package-lock.json" && \
cmp -s requirements/frontend/package-1.0.json "$(FRONTEND_NPM_DIR)/package/package-1.0.json" && \
cmp -s requirements/frontend/package-lock-1.0.json "$(FRONTEND_NPM_DIR)/package/package-lock-1.0.json" || \
    { printf 'ERROR: stale or incomplete frontend cache. Run make frontend-npm-fetch DATA_DIR="%s"\n' "$(DATA_DIR)" >&2; exit 2; }
endef

frontend-npm-fetch: ## Populate an offline npm cache from the committed frontend lockfiles
	@NODE_IMAGE="$(NODE_IMAGE)" bash data-bundles/fetch/fetch-frontend-npm-cache.sh "$(DATA_DIR)"

# A stale cache stops here, before a build.
.PHONY: frontend-npm-cache
frontend-npm-cache:
	@test -d "$(FRONTEND_NPM_DIR)" || $(MAKE) frontend-npm-fetch DATA_DIR="$(DATA_DIR)"
	@$(check_frontend_cache)

# Before the long builds.
ifneq ($(filter build-all frontend $(FRONTEND_OLD_NAMES),$(MAKECMDGOALS)),)
ifeq ($(filter yes no,$(BROWSERS)),)
$(error BROWSERS is yes or no, and not $(BROWSERS))
endif
ifeq ($(BROWSERS)$(filter %-no-browsers,$(FRONTEND_IMAGE)),no)
$(error $(FRONTEND_IMAGE) can't name a build without browsers. End it with -no-browsers, or leave FRONTEND_IMAGE and FRONTEND_NODE_IMAGE out)
endif
endif

frontend: frontend-npm-cache node ## Build spt-frontend: Node, npm packages, Vite, Vitest, Playwright and both browsers (needs internet; BROWSERS=no: without browsers)
	@if [ "$(abspath $(DATA_DIR))" != "$(abspath data-bundles/sources)" ]; then \
	    printf '==> Staging frontend npm cache from %s into Docker build context\n' "$(DATA_DIR)"; \
	    mkdir -p data-bundles/sources/frontend-npm; \
	    rm -rf data-bundles/sources/frontend-npm/node22; \
	    cp -a "$(DATA_DIR)/frontend-npm/node22" data-bundles/sources/frontend-npm/; \
	fi
	$(FRONTEND_BUILD) $(SITE_REPOS_ARG) --build-arg NODE_IMAGE=$(NODE_IMAGE) $(FRONTEND_KIND) \
	    -f images/frontend/Dockerfile .
	$(FOLLOW)

# Before 2.2.1 these were two images. Their names stay until SPT 3, for the targets and for the image.
$(FRONTEND_OLD_NAMES): frontend ## The names of the frontend image before 2.2.1

frontend-npm-smoke: ## Offline npm install/import smoke for frontend dependency cache
	@bash tests/containers/frontend-npm-smoke.sh "$(REGISTRY)" "$(TAG)"

frontend-npm-verify: ## Match the frontend inputs and verify cache checksums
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
