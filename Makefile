OPA_VERSION      := 0.70.0
CONFTEST_VERSION := 0.56.0

# Local binaries by default; `make DOCKER=1 <target>` runs the pinned images.
ifdef DOCKER
OPA      := docker run --rm -v $(CURDIR):/src -w /src openpolicyagent/opa:$(OPA_VERSION)
CONFTEST := docker run --rm -v $(CURDIR):/project -w /project openpolicyagent/conftest:v$(CONFTEST_VERSION)
else
OPA      ?= opa
CONFTEST ?= conftest
endif
TERRAFORM ?= terraform

POLICY     := policy
EXCEPTIONS := examples/exceptions.json
GOOD       := examples/compliant/tfplan.json
BAD        := examples/noncompliant/tfplan.json

# Every rule in the catalog must fire on the non-compliant fixture.
RULES := S3_001 S3_002 S3_003 IAM_001 IAM_002 IAM_003 NET_001 NET_002 \
         RDS_001 RDS_002 RDS_003 EBS_001 EKS_001 TAG_001

.PHONY: all fmt fmt-check check test conftest fixtures clean

all: fmt-check check test conftest

fmt:
	$(OPA) fmt --write $(POLICY)

fmt-check:
	$(OPA) fmt --diff --fail $(POLICY)

check:
	$(OPA) check --strict $(POLICY)

test:
	$(OPA) test -v $(POLICY)

# The compliant plan must pass; the non-compliant one must fail on every rule.
conftest:
	$(CONFTEST) test --policy $(POLICY) --data $(EXCEPTIONS) $(GOOD)
	@out="$$($(CONFTEST) test --no-color --policy $(POLICY) --data $(EXCEPTIONS) $(BAD))"; status=$$?; \
	echo "$$out"; \
	if [ $$status -eq 0 ]; then echo "error: $(BAD) passed but should fail"; exit 1; fi; \
	for id in $(RULES); do \
		echo "$$out" | grep -q "\[$$id/" || { echo "error: $$id did not fire on $(BAD)"; exit 1; }; \
	done; \
	echo "ok: $(BAD) fails on all $(words $(RULES)) rules"

