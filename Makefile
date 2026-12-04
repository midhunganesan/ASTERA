.PHONY: install lint typecheck security test demo serve

PYTHON ?= python

install:
	$(PYTHON) -m pip install -r requirements.txt
	$(PYTHON) -m pip install -e ".[dev]"

lint:
	ruff check .

typecheck:
	mypy --strict agent_module contracts guard

security:
	bandit -r agent_module contracts guard -q
	pip-audit

test:
	pytest --cov --cov-fail-under=95

demo:
	$(PYTHON) -m agent_module.demo

serve:
	uvicorn agent_module.api:app --host 127.0.0.1 --port 8002 --reload

