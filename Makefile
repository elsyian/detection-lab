# detection-lab runner for Linux/macOS. Windows: ./lab.ps1 <verb>.

COMPOSE ?= docker compose
PYTHON ?= python3
SERVICE ?=

# The analyst job writes ./reports as you, not as a container uid.
export LAB_UID := $(shell id -u)
export LAB_GID := $(shell id -g)

.PHONY: help up down report check logs status clean test lint

help: ## list the verbs
	@grep -E '^[a-z]+:.*## ' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  make %-8s %s\n", $$1, $$2}'

up: ## build images and start the lab in the background
	$(COMPOSE) up -d --build
	@echo "Lab is up. Give it ~4 minutes of traffic, then: make report"

down: ## stop the lab (keeps volumes, so logs survive)
	$(COMPOSE) down

report: ## run the analyst job: reports/lab-report.{md,html,json}
	@mkdir -p reports
	$(COMPOSE) --profile tools build analyst
	$(COMPOSE) --profile tools run --rm analyst

check: ## assert every detection fired (what CI runs)
	$(PYTHON) tests/check_lab.py reports/lab-report.json

logs: ## follow logs (make logs SERVICE=victim for one service)
	$(COMPOSE) logs -f --tail=100 $(SERVICE)

status: ## show containers and health
	$(COMPOSE) ps

clean: ## stop the lab, delete its volumes and generated reports
	$(COMPOSE) --profile tools down -v --remove-orphans
	find reports -mindepth 1 ! -name .gitkeep -delete

test: ## unit tests for the helper scripts
	$(PYTHON) -m unittest discover -s tests -t . -v

lint: ## ruff + mypy + compose validation
	$(PYTHON) -m ruff check .
	$(PYTHON) -m mypy
	$(COMPOSE) --profile tools config -q
