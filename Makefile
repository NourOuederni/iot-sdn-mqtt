# Shortcuts. 'make' alone lists them.
PY      := python3
VENV_PY := $(shell [ -x .venv/bin/python ] && echo .venv/bin/python || echo python3)

.PHONY: help install certs dataset train check controller deploy test watch notify dashboard console monitor doc clean

help:
	@echo "make install     install packages and the controller framework"
	@echo "make certs       generate the TLS certificates in certs/"
	@echo "make dataset     turn logs/stats.csv into data/normal_traffic.csv (anomaly model)"
	@echo "make train       train the anomaly model: config/anomaly_model.json"
	@echo "make check       unit tests + controller test with a fake switch (no root)"
	@echo "sudo make deploy start the whole lab and open the lab prompt"
	@echo "sudo make test   deploy, run the 11 scenarios, write the reports, stop"
	@echo "make watch       follow the alerts live (second terminal)"
	@echo "make notify      send warning and critical alerts to Telegram"
	@echo "make dashboard   live web view of the topology: http://localhost:8080"
	@echo "make console     animated full-screen monitoring console: http://localhost:8090"
	@echo "make monitor     write docs/monitoring_report.md"
	@echo "make doc         write docs/network_documentation.md"
	@echo "make controller  run only the controller (foreground)"
	@echo "sudo make clean  stop leftovers after a crash"

install:
	bash scripts/install.sh

check:
	$(PY) tests/test_units.py
	$(PY) tests/test_anomaly.py
	$(PY) tests/test_anomaly_policy.py
	$(VENV_PY) tests/test_anomaly_model.py
	$(VENV_PY) tests/test_controller_protocol.py

controller:
	$(VENV_PY) controller/run_controller.py

deploy:
	$(PY) automation/deploy.py

test:
	$(PY) automation/run_tests.py

watch:
	$(PY) automation/alert_watcher.py

notify:
	$(PY) automation/alert_watcher.py --min warning --exec "$(PY) automation/notify.py"

dashboard:
	$(PY) automation/dashboard.py

console:
	$(PY) automation/console.py

monitor:
	$(PY) automation/monitor_report.py

doc:
	$(PY) automation/gen_doc.py

clean:
	bash scripts/clean.sh

certs:
	bash scripts/gen_certs.sh

dataset:
	$(PY) automation/make_dataset.py

train:
	$(VENV_PY) automation/train_model.py
