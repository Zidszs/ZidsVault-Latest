variable "kubeconfig_path" {
  description = "Kubeconfig for any Kubernetes cluster."
  type        = string
  default     = ""
}

variable "kube_context" {
  description = "Optional kubeconfig context."
  type        = string
  default     = ""
}

provider "kubernetes" {
  config_path    = var.kubeconfig_path != "" ? var.kubeconfig_path : null
  config_context = var.kube_context != "" ? var.kube_context : null
}

provider "helm" {
  kubernetes {
    config_path    = var.kubeconfig_path != "" ? var.kubeconfig_path : null
    config_context = var.kube_context != "" ? var.kube_context : null
  }
}

module "zidsvault" {
  source = "../.."

  namespace = "zidsvault"
  values_files = [
    abspath("${path.module}/../../helm/zidsvault/values-prod.example.yaml"),
  ]
}

output "release_status" {
  value = module.zidsvault.release_status
}
