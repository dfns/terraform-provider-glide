# Terraform Provider: Glide

[![GitHub Release](https://img.shields.io/github/v/release/dfns/terraform-provider-glide)](https://github.com/dfns/terraform-provider-glide/releases/latest)

Terraform provider for Glide, Dfns Privileged Access Management. It manages Glide access providers and rules through
Glide's governance API, and is published on the [OpenTofu registry](https://search.opentofu.org/provider/dfns/glide)
as `dfns/glide`, and on ghcr.io.

## Example Usage

```terraform
terraform {
  required_providers {
    glide = {
      source  = "dfns/glide"
      version = "~> 1.0"
    }
  }
}

provider "glide" {
  governance_api_url = "https://abc123.execute-api.eu-west-3.amazonaws.com/prod/"
  aws_region         = "eu-west-3"
}

resource "glide_access_provider" "prod_jump" {
  type = "aws-iam-jump"
  with = {
    roleArn      = "arn:aws:iam::111111111111:role/GlideIAMJumpProvider"
    jumpRoleArn  = "arn:aws:iam::111111111111:role/GlideJumpRole"
    principalArn = "arn:aws:iam::222222222222:role/runner"
  }
}

resource "glide_access_rule" "prod_jump" {
  name                 = "Prod jump"
  description          = "Assume the jump role in production"
  max_duration_seconds = 3600
  requester_groups     = ["00000000-0000-0000-0000-000000000001"]

  target_provider_id = glide_access_provider.prod_jump.id
  target = {
    targetRoleArn = { values = ["arn:aws:iam::111111111111:role/prod-admin"] }
  }
}
```

The provider signs requests with AWS SigV4, using the same credential chain as the AWS CLI. See [the docs](docs/index.md).

### Installing from ghcr.io

Each release is also pushed to `ghcr.io/dfns/terraform-provider-glide` as an OCI artifact. To install it from there
rather than the OpenTofu registry, add this to the OpenTofu CLI configuration (`~/.tofurc`):

```hcl
provider_installation {
  oci_mirror {
    repository_template = "ghcr.io/dfns/terraform-provider-${type}"
    include             = ["registry.opentofu.org/dfns/glide"]
  }
  direct {
    exclude = ["registry.opentofu.org/dfns/glide"]
  }
}
```

OpenTofu only records the checksums of the platform that installed it, so run `tofu providers lock` with a `-platform`
for every platform that uses the lock file.

## Developing the Provider

- `make generate` regenerates the governance API client and the documentation.
- `make testacc` runs the acceptance tests with [OpenTofu](https://opentofu.org) against an in-process fake of the
  governance API, so it needs `tofu` on the `PATH` but no Glide deployment.
- `make openapi GLIDE_DIR=../glide` refreshes `openapi-governance.yml` from a glide checkout. Glide's spec refers to
  schemas in its private `openapi.yml`, which the command inlines.

Releases are cut weekly by semantic-release from the conventional commits on `main`, then built and signed by
GoReleaser and pushed to ghcr.io.
