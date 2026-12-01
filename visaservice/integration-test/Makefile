# The visa service's script tests, against the debug zpt and vs-admin in the
# repository root's target/ directory. The zpt scripts read their fixtures
# from pregen/; set PREGEN to another directory holding the same files (the
# root `make test` points it at a copy recompiled by this tree's zplc).
.PHONY: test

test:
	@echo "==== TRY zpt-test.sh ===="
	./zpt-test.sh
	@echo "==== TRY zpt-test-connect.sh ===="
	./zpt-test-connect.sh
	@echo "==== TRY zpt-test-oidc.sh ===="
	./zpt-test-oidc.sh
	@echo "==== TRY tag-test.sh ===="
	./tag-test.sh
	@echo "==== TRY admin-actor-test.sh ===="
	./admin-actor-test.sh

