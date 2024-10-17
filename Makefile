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

# Regenerate the plan fixtures offline: the example providers skip credential
# checks, so dummy keys are enough. The timestamp is dropped and
# relevant_attributes (emitted in random order) sorted to keep diffs clean.
fixtures: export FIXTURE_FILTER := del(.timestamp) | if .relevant_attributes then .relevant_attributes |= sort_by(.resource, .attribute) else . end
fixtures:
	@for dir in examples/compliant examples/noncompliant; do \
		echo "planning $$dir"; \
		( cd $$dir && \
		  export AWS_ACCESS_KEY_ID=mock AWS_SECRET_ACCESS_KEY=mock && \
		  $(TERRAFORM) init -input=false -backend=false >/dev/null && \
		  $(TERRAFORM) plan -input=false -refresh=false -out=tfplan.binary >/dev/null && \
		  $(TERRAFORM) show -json tfplan.binary | jq "$$FIXTURE_FILTER" > tfplan.json && \
		  rm -f tfplan.binary ) || exit 1; \
	done

clean:
	rm -rf examples/*/.terraform examples/*/.terraform.lock.hcl examples/*/tfplan.binary
