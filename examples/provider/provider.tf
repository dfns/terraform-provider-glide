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
