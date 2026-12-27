PY ?= python3
.PHONY: test lock audit install

test:  ## unit + handler tests (no dependencies needed)
	$(PY) -m unittest discover -s tests -v

lock:  ## resolve and hash-pin dependencies; commit the .lock files (needs: pip install pip-tools)
	pip-compile --generate-hashes --output-file=requirements-gateway.lock requirements-gateway.txt
	pip-compile --generate-hashes --output-file=requirements-shipper.lock requirements-shipper.txt

audit:  ## check the pinned versions for known vulnerabilities (needs: pip install pip-audit)
	pip-audit -r requirements-gateway.lock
	pip-audit -r requirements-shipper.lock

install:  ## install exactly the pinned, hash-verified versions
	@test -f requirements-gateway.lock && test -f requirements-shipper.lock || { echo "No lock files: run 'make lock' first"; exit 1; }
	pip install --require-hashes -r requirements-gateway.lock -r requirements-shipper.lock
