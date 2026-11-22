package main

//go:generate go tool oapi-codegen --config=.api-codegen-governance.yaml openapi-governance.yml

// Format Terraform code for use in documentation.
//go:generate terraform fmt -recursive ./examples/

// Generate documentation.
//go:generate go tool tfplugindocs generate --provider-name glide
