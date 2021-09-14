PYTHON ?= python3
WEB := web
HOST ?= 0.0.0.0
PORT ?= 8080

.PHONY: install test lint typecheck run format clean

install:
	$(PYTHON) -m venv .venv
	.venv/bin/pip install --upgrade pip
	.venv/bin/pip install -e ".[dev]"
	cd $(WEB) && npm install --no-audit --no-fund

test:
	$(PYTHON) -m pytest -q
	cd $(WEB) && npx vitest run

lint:
	$(PYTHON) -m ruff check .
	cd $(WEB) && npx tsc --noEmit

typecheck:
	cd $(WEB) && npx tsc --noEmit

run:
	$(PYTHON) -m canary serve --host $(HOST) --port $(PORT)

format:
	$(PYTHON) -m ruff format .

clean:
	rm -rf .pytest_cache .ruff_cache build dist *.egg-info
	rm -rf $(WEB)/dist $(WEB)/node_modules
