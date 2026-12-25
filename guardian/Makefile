.PHONY: setup dev prod run-dev run-server test clean

setup:
	@./scripts/setup.sh

dev:
	@./scripts/build-dev.sh

prod:
	@./scripts/build-pkg.sh

run-dev:
	@./scripts/run-dev.sh

run-server:
	@./scripts/run-server-dev.sh

test:
	@python3 -m unittest discover -s tests -v
	@for script in scripts/*.sh scripts/pkg-scripts/*.in; do bash -n "$$script"; done

clean:
	@rm -rf build/ test-results/
