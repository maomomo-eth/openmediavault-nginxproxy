# SPDX-License-Identifier: GPL-3.0-only
export LC_ALL := C.UTF-8
export LANG := C.UTF-8
export PYTHONUTF8 := 1
export PYTHONIOENCODING := utf-8
export DO_NOT_TRACK := 1
export UV_CACHE_DIR := .work/uv-cache
export npm_config_cache := .work/npm-cache
export npm_config_audit := false
export npm_config_fund := false
export npm_config_update_notifier := false
export PHP ?= php
export NGINX_BIN ?= nginx
PYTHON ?= python3

.PHONY: build test check lint omv
build:
	$(PYTHON) -B scripts/build.py

test:
	mkdir -p .work
	for file in src/*.php src/*/*.inc tests/*.php; do "$(PHP)" -n -l "$$file" || exit 1; done
	sh -n debian/prerm
	sh -n debian/postrm
	$(PYTHON) -B -m unittest discover -s tests -v

check: build
	$(PYTHON) -B scripts/check.py

lint:
	markdownlint-cli2 --config .markdownlint.json README.md docs/*.md
	npx --yes @lint-md/cli@3.0.0 --config .lintmdrc README.md docs/*.md

omv: check
	sh tests/omv.sh
