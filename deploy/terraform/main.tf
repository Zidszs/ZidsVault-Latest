locals {
  chart_path = var.chart_path != "" ? var.chart_path : abspath("${path.module}/../helm/zidsvault")
}

resource "kubernetes_namespace" "zidsvault" {
  count = var.create_namespace ? 1 : 0

  metadata {
    name = var.namespace
    labels = {
      "app.kubernetes.io/name" = "zidsvault"
    }
  }
}

resource "helm_release" "zidsvault" {
  name             = var.release_name
  namespace        = var.namespace
  chart            = local.chart_path
  timeout          = var.timeout_seconds
  atomic           = var.atomic
  create_namespace = false
  values           = [for path in var.values_files : file(path)]

  depends_on = [kubernetes_namespace.zidsvault]
}
