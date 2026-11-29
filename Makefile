# Shortcuts. 'make' alone lists them.
PY      := python3
VENV_PY := $(shell [ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)

.PHONY: help install check controller deploy test watch monitor doc clean

help:
	@echo "make install     install packages and the controller framework"
	@echo "make check       unit tests + controller test with a fake switch (no root)"
	@echo "sudo make deploy start the whole lab and open the lab prompt"
	@echo "sudo make test   deploy, run the 9 scenarios, write the reports, stop"
	@echo "make watch       follow the alerts live (second terminal)"
	@echo "make monitor     write docs/monitoring_report.md"
	@echo "make doc         write docs/network_documentation.md"
	@echo "make controller  run only the controller (foreground)"
	@echo "sudo make clean  stop leftovers after a crash"

install:
	bash scripts/install.sh

check:
	$(PY) tests/test_units.py
	$(VENV_PY) tests/test_controller_protocol.py

controller:
	$(VENV_PY) controller/run_controller.py

deploy:
	$(PY) automation/deploy.py

test:
	$(PY) automation/run_tests.py

watch:
	$(PY) automation/alert_watcher.py

monitor:
	$(PY) automation/monitor_report.py

doc:
	$(PY) automation/gen_doc.py

clean:
	bash scripts/clean.sh
