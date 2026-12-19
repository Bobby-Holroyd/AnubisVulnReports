SHELL := /bin/bash
PYTHON ?= .venv/bin/python
PIP ?= .venv/bin/pip
PYTHONPATH := backend

.PHONY: help setup frontend-install frontend-build build test test-cov lint dev-backend dev-frontend migrate seed ingest run docker-build docker-up docker-down snapshot-patches secret-scan clean

help:
	@echo "Anubis targets:"
	@echo "  setup             Create .venv and install backend + dev requirements"
	@echo "  frontend-install  npm install in frontend/"
	@echo "  frontend-build    Type-check and build the React frontend"
	@echo "  migrate           alembic upgrade head (uses ANUBIS_DATABASE_URL, default SQLite)"
	@echo "  seed              Idempotent PoC seed (120 assets, 4 demo scans, enrichments)"
	@echo "  ingest            Ingest staged existing Nessus data (or pass MODE=nessus_api DATE_FROM=... DATE_TO=...)"
	@echo "  test              Run backend pytest suite"
	@echo "  lint              Run ruff static checks on backend and scripts"
	@echo "  dev-backend       Run FastAPI on :8000 (auto-reload)"
	@echo "  dev-frontend      Run Vite dev server on :5173 (proxies /api to :8000)"
	@echo "  docker-up         Build and start Postgres + Anubis via docker compose"
	@echo "  docker-down       Stop docker compose services (volumes retained)"
	@echo "  snapshot-patches  Refresh MSRC SUG v2.0 patch snapshot from the live API"
	@echo "  secret-scan       Scan tracked files for credentials/secrets"

setup:
	python3 -m venv .venv
	$(PIP) install --upgrade pip
	$(PIP) install -r backend/requirements-dev.txt

frontend-install:
	cd frontend && npm install --no-audit --no-fund

frontend-build:
	cd frontend && npm run build

build: frontend-build

migrate:
	cd backend && PYTHONPATH=. ../$(PYTHON) -m alembic -c alembic.ini upgrade head

seed:
	PYTHONPATH=backend $(PYTHON) -m app.cli seed-demo

ingest:
	PYTHONPATH=backend $(PYTHON) -m app.cli ingest --mode $(or $(MODE),existing_data) $(if $(DATE_FROM),--date-from $(DATE_FROM)) $(if $(DATE_TO),--date-to $(DATE_TO))

test:
	PYTHONPATH=backend $(PYTHON) -m pytest backend/tests

lint:
	.venv/bin/ruff check --select E9,F401,F63,F7,F82 backend/app backend/tests scripts

test-cov:
	PYTHONPATH=backend $(PYTHON) -m pytest backend/tests --cov=app --cov-report=term-missing

dev-backend:
	PYTHONPATH=backend $(PYTHON) -m uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000 --reload

dev-frontend:
	cd frontend && npm run dev

run:
	PYTHONPATH=backend $(PYTHON) -m uvicorn app.main:create_app --factory --host 0.0.0.0 --port 8000

docker-build:
	docker compose build

docker-up:
	docker compose up -d --build

docker-down:
	docker compose down

snapshot-patches:
	PYTHONPATH=backend $(PYTHON) scripts/fetch_patch_snapshot.py

secret-scan:
	bash scripts/secret_scan.sh

clean:
	rm -rf frontend/dist backend/.pytest_cache .pytest_cache
	find backend -name __pycache__ -type d -prune -exec rm -rf {} +
