default: fmt lint install generate

GLIDE_DIR ?= ../glide

build:
	go build -v ./...

install: build
	go install -v .

lint:
	golangci-lint run

generate:
	go generate ./...

# Refreshes the governance API contract from a glide checkout.
openapi:
	go run ./internal/governance/bundle $(GLIDE_DIR)/openapi-governance.yml openapi-governance.yml
	go generate ./...

fmt:
	gofmt -s -w -e .

# Runs the acceptance tests with OpenTofu against an in-process fake of the governance API.
testacc:
	TF_ACC=1 TF_ACC_TERRAFORM_PATH="$(shell which tofu)" TF_ACC_PROVIDER_HOST=registry.opentofu.org TF_ACC_PROVIDER_NAMESPACE=hashicorp \
		go test -v -cover -timeout 10m ./...

.PHONY: fmt lint testacc build install generate openapi
