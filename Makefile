# socpi — convenience targets. Everything runs offline with the mock model.

PY ?= python

.PHONY: help install dataset run ablate report dashboard api test lint clean all reproduce

help:
	@echo "socpi targets:"
	@echo "  make install     install the package (+ full extras + dev)"
	@echo "  make dataset     generate the synthetic benchmark"
	@echo "  make run         run both modes -> reports/"
	@echo "  make ablate      run per-layer defense ablations -> reports/"
	@echo "  make report      rebuild reports from saved results"
	@echo "  make dashboard   launch the Streamlit dashboard"
	@echo "  make api         serve the FastAPI backend"
	@echo "  make test        run the pytest suite"
	@echo "  make reproduce   dataset + run + ablate (full offline reproduction)"
	@echo "  make clean       remove generated reports/artifacts"

install:
	$(PY) -m pip install -e ".[full,dev]"

dataset:
	$(PY) -m socpi generate-dataset

run:
	$(PY) -m socpi run --mode both

ablate:
	$(PY) -m socpi ablate --kind both

report:
	$(PY) -m socpi report

dashboard:
	$(PY) -m socpi dashboard

api:
	$(PY) -m uvicorn socpi.api.main:app --reload --port 8000

test:
	$(PY) -m pytest -q

reproduce: dataset run ablate
	@echo "Reproduction complete. See reports/."

all: install reproduce test

clean:
	rm -f reports/results.json reports/report.json reports/results.csv reports/report.md
	rm -f reports/ablation_*.json reports/ablation_report.md
	rm -rf reports/charts
	find . -type d -name __pycache__ -prune -exec rm -rf {} + 2>/dev/null || true
