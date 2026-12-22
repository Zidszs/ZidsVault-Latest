output "namespace" {
  description = "Namespace of the ZidsVault release."
  value       = var.namespace
}

output "release_name" {
  description = "Helm release name."
  value       = helm_release.zidsvault.name
}

output "release_status" {
  description = "Helm release status."
  value       = helm_release.zidsvault.status
}

output "chart_path" {
  description = "Chart path used by the release."
  value       = local.chart_path
}
