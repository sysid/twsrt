.DEFAULT_GOAL := help

VERSION = $(shell cat VERSION)

app_root := $(CURDIR)
pkg_src = $(app_root)/src/twsrt
tests_src = $(app_root)/tests
# Not edited here: the pin is SRT_SCHEMA_VERSION, next to the key table it describes.
# Override on the command line to try a new srt (doc/REFERENCE.md "Adopting a vendor release").
SRT_VERSION := $(shell sed -n 's/^SRT_SCHEMA_VERSION = "\(.*\)"$$/\1/p' $(pkg_src)/lib/extensions.py)

# Ordered deliberately: the gate runs BEFORE build, so a failure costs seconds.
.PHONY: all
all: clean lint ty test build  ## test and build (GitHub Actions publishes, see `release`)

################################################################################
# Testing \
TESTING:  ## ############################################################

.PHONY: test
test: test-unit  ## run tests

.PHONY: test-unit
test-unit:  ## run all tests except "integration" marked
	RUN_ENV=local uv run python -m pytest -m "not (integration or experimentation)" --cov-config=pyproject.toml --cov-report=html --cov-report=term --cov=$(pkg_src) tests

.PHONY: reference
reference:  ## rewrite the generated Controls and Translation table sections of doc/REFERENCE.md
	uv run python scripts/reference.py --write

# Not part of `test`: it reads the srt installed on this machine.
.PHONY: srt-schema-check
srt-schema-check:  ## fail when the installed srt is not SRT_VERSION or its keys drift from doctor's table
	uv run python scripts/srt-schema-check.py --pin $(SRT_VERSION)

################################################################################
# Code Quality \
QUALITY:  ## ############################################################

.PHONY: format
format:  ## perform ruff formatting
	@uv run ruff format $(pkg_src) $(tests_src)

.PHONY: lint
lint:  ## check style with ruff
	uv run ruff check --fix $(pkg_src) $(tests_src)

.PHONY: ty
ty:  ## check type hint annotations
	uv run ty check $(pkg_src)

.PHONY: static-analysis
static-analysis: lint format ty  ## run all static analysis

.PHONY: pre-commit-install
pre-commit-install:  ## install pre-commit hooks
	uv run pre-commit install

################################################################################
# Building, Deploying \
BUILDING:  ## ############################################################

.PHONY: build
build: clean format  ## format and build
	uv build

.PHONY: install-srt
install-srt:  ## install Anthropic Sandbox Runtime SRT_VERSION globally via npm
	npm install -g @anthropic-ai/sandbox-runtime@$(SRT_VERSION)

.PHONY: install
# The completion line has no shell metacharacters, so make execs twsrt directly
# instead of via /bin/sh and typer's shell detection finds the interactive shell.
install:  ## install as uv tool
	uv tool install -e .
	-twsrt --install-completion

.PHONY: uninstall
uninstall:  ## uninstall uv tool
	uv tool uninstall twsrt

.PHONY: bump-major
bump-major:  ## open a release PR for the next major version
	@$(MAKE) release-pr PART=major

.PHONY: bump-minor
bump-minor:  ## open a release PR for the next minor version
	@$(MAKE) release-pr PART=minor

.PHONY: bump-patch
bump-patch:  ## open a release PR for the next patch version
	@$(MAKE) release-pr PART=patch

.PHONY: release-pr
# The PR description is the release notes GitHub would generate now, to show what is about to ship.
# --fill alone leaves it empty, because the bump commit has no body.
release-pr:
	@test -n "$(PART)" || { echo "use make bump-major, bump-minor or bump-patch"; exit 1; }
	@git diff --quiet HEAD || { echo "commit or stash your changes first"; exit 1; }
	git switch main && git pull --ff-only
	git switch -c "release/v$$(uv run bump-my-version show --increment $(PART) new_version)"
	uv run bump-my-version bump --commit --no-tag $(PART)
	git push -u origin HEAD
	notes="$$(gh api "repos/{owner}/{repo}/releases/generate-notes" \
		-f tag_name="v$$(cat VERSION)" -f target_commitish=main --jq .body)" && \
	gh pr create --base main --fill --body "$$notes"

.PHONY: release
# Tag the merge commit of the release PR, not HEAD: another PR may have been merged after the
# bump, and its changes belong in the next release.
# Tag only after a green build: the tag publishes, release.yml runs no tests, and PyPI does not
# accept the same file twice.
release:  ## after the merge: tag the release PR's merge commit, GH Actions publishes
	git switch main && git pull --ff-only
	@v="v$$(cat VERSION)"; \
	sha="$$(gh pr view "release/$$v" --json mergeCommit --jq '.mergeCommit.oid // empty')"; \
	test -n "$$sha" || { echo "release/$$v is not merged"; exit 1; }; \
	conclusion="$$(gh run list --workflow build.yml --commit "$$sha" --event push --limit 1 \
		--json conclusion --jq '.[].conclusion')"; \
	test "$$conclusion" = success || { \
		echo "build on $$sha is not green: $${conclusion:-pending}"; exit 1; }; \
	gh release create "$$v" --target "$$sha" --generate-notes

# Disabled: a manual upload skips the green build check in `make release`. Kept as a fallback in
# case Trusted Publishing is not available.
# .PHONY: publish
# publish:  ## (fallback) manual PyPI upload via twine
# 	uvx twine upload --verbose dist/*

.PHONY: pypi-version
pypi-version:  ## show the latest release on PyPI next to the local version
	@json="$$(curl -fsS --max-time 15 https://pypi.org/pypi/twsrt/json)" && \
	printf '%s' "$$json" | jq -r '"PyPI:  \(.info.version)  (uploaded \(.urls[0].upload_time_iso_8601))"' && \
	echo "local: $(VERSION)"

################################################################################
# Clean \
CLEAN:  ## ############################################################

.PHONY: clean
clean: clean-build clean-pyc  ## remove all build, test, coverage and Python artifacts

.PHONY: clean-build
clean-build:
	rm -fr build/ dist/ .eggs/
	find . \( -path ./env -o -path ./venv -o -path ./.env -o -path ./.venv \) -prune -o -name '*.egg-info' -exec rm -fr {} +
	find . \( -path ./env -o -path ./venv -o -path ./.env -o -path ./.venv \) -prune -o -name '*.egg' -exec rm -f {} +

.PHONY: clean-pyc
clean-pyc:
	find . -name '*.pyc' -exec rm -f {} +
	find . -name '*.pyo' -exec rm -f {} +
	find . -name '*~' -exec rm -f {} +
	find . -name '__pycache__' -exec rm -fr {} +

################################################################################
# Misc \
MISC:  ## ############################################################

# The tape and its setup live in the git-ignored thoughts/ tree, so this target
# works only in a checkout that has them. The leak check greps the transcript
# for the recording user's home and login; it runs after vhs, so on a failure
# the tracked doc/demo.* are already overwritten: restore them with git.
DEMO_DIR := thoughts/docs/demo

.PHONY: demo
demo:  ## re-record doc/demo.gif + doc/demo.mp4 with vhs (plain terminal only), then leak-check
	@test -f $(DEMO_DIR)/demo.tape || { echo "$(DEMO_DIR)/demo.tape not found (thoughts/ is not versioned)"; exit 1; }
	vhs $(DEMO_DIR)/demo.tape
	@if grep -n -i -E '/Users/|$(shell id -un)' $(DEMO_DIR)/demo.txt; then \
		echo "leak check failed: $(DEMO_DIR)/demo.txt names the local user; do not commit doc/demo.*"; \
		exit 1; \
	fi
	@echo "leak check clean; watch doc/demo.gif once before committing"

define PRINT_HELP_PYSCRIPT
import re, sys

for line in sys.stdin:
	match = re.match(r'^([a-zA-Z0-9_-]+):.*?## (.*)$$', line)
	if match:
		target, help = match.groups()
		print("\033[36m%-20s\033[0m %s" % (target, help))
endef
export PRINT_HELP_PYSCRIPT

.PHONY: help
help:
	@uv run python -c "$$PRINT_HELP_PYSCRIPT" < $(MAKEFILE_LIST)
