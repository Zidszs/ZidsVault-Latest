{{/*
Expand the name of the chart.
*/}}
{{- define "zidsvault.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "zidsvault.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "zidsvault.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "zidsvault.labels" -}}
helm.sh/chart: {{ include "zidsvault.chart" . }}
{{ include "zidsvault.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "zidsvault.selectorLabels" -}}
app.kubernetes.io/name: {{ include "zidsvault.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "zidsvault.mcpSelectorLabels" -}}
{{ include "zidsvault.selectorLabels" . }}
app.kubernetes.io/component: mcp
{{- end }}

{{- define "zidsvault.adminSelectorLabels" -}}
{{ include "zidsvault.selectorLabels" . }}
app.kubernetes.io/component: admin
{{- end }}

{{- define "zidsvault.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "zidsvault.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "zidsvault.configMapName" -}}
{{- printf "%s-config" (include "zidsvault.fullname" .) }}
{{- end }}

{{- define "zidsvault.image" -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) }}
{{- end }}
