variable "namespace" {
  description = "Namespace that receives the Helm release."
  type        = string
  default     = "zidsvault"
}

variable "create_namespace" {
  description = "Create the namespace before installing the chart."
  type        = bool
  default     = true
}

variable "release_name" {
  description = "Helm release name."
  type        = string
  default     = "zidsvault"
}

variable "chart_path" {
  description = "Path to the local Helm chart."
  type        = string
  default     = ""
}

variable "values_files" {
  description = "Helm values files. Keep secrets out of these files."
  type        = list(string)
  default     = []
}

variable "timeout_seconds" {
  description = "Helm install/upgrade timeout."
  type        = number
  default     = 300
}

variable "atomic" {
  description = "Roll back the Helm release if install or upgrade fails."
  type        = bool
  default     = true
}
