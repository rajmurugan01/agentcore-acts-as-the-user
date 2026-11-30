# Region is pinned: the shell's AWS_REGION can silently override AWS_DEFAULT_REGION for CLI calls.
export AWS_REGION ?= us-east-1
export AWS_DEFAULT_REGION ?= us-east-1
# Looked up only for deploy and destroy, so that make test stays offline.
ACCOUNT = CDK_DEFAULT_ACCOUNT=$${CDK_DEFAULT_ACCOUNT:-$$(aws sts get-caller-identity --query Account --output text)}

install:
	cd cdk && npm install
	python3 -m pip install --quiet boto3

deploy: install
	cd cdk && $(ACCOUNT) npx cdk deploy --require-approval never --outputs-file cdk.outputs.json

test:
	python3 -m unittest discover -s demo -v

# Keep the demo's exit code: a plain pipe into tee would hide a failed case.
demo:
	python3 demo/demo.py > docs/transcript.txt 2>&1; s=$$?; cat docs/transcript.txt; exit $$s

destroy:
	cd cdk && $(ACCOUNT) npx cdk destroy --force

.PHONY: install deploy test demo destroy
