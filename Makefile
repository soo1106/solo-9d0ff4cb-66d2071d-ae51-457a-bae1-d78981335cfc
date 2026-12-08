.PHONY: up down logs test dual-demo

up:
	docker compose up --build

down:
	docker compose down

logs:
	docker compose logs -f udp-probe

# Requires a venv with Flask + pytest (see README / requirements-dev.txt).
test:
	PYTHONPATH=. .venv/bin/python -m pytest -q tests

# Dual-address three-phase demo, stdlib only (no Flask needed).
dual-demo:
	python3 dual_link.py
