{{/*
Expand the name of the chart.
*/}}
{{- define "1sec.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "1sec.fullname" -}}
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

{{/*
Chart label
*/}}
{{- define "1sec.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "1sec.labels" -}}
helm.sh/chart: {{ include "1sec.chart" . }}
{{ include "1sec.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "1sec.selectorLabels" -}}
app.kubernetes.io/name: {{ include "1sec.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
ServiceAccount name
*/}}
{{- define "1sec.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "1sec.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/* appVersion describes the chart's target. It is not a verified registry tag. */}}
{{- define "1sec.image" -}}
{{- $repo := required "Set image.repository to a verified repository" .Values.image.repository -}}
{{- $tag := .Values.image.tag | default "" -}}
{{- $digest := .Values.image.digest | default "" -}}
{{- if and $tag $digest -}}
  {{- fail "Choose only one of image.tag and image.digest" -}}
{{- else if $digest -}}
  {{- if not (regexMatch "^sha256:[0-9a-f]{64}$" (toString $digest)) -}}
    {{- fail "Use a verified SHA-256 digest for image.digest" -}}
  {{- end -}}
  {{- printf "%s@%s" $repo $digest -}}
{{- else -}}
  {{- $tag = required "Set a verified image.digest or image.tag before installing or upgrading" $tag -}}
  {{- if or (eq (toString $tag) "latest") (not (regexMatch "^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$" (toString $tag))) -}}
    {{- fail "Use an explicit image.tag other than latest" -}}
  {{- end -}}
  {{- printf "%s:%s" $repo (toString $tag) -}}
{{- end -}}
{{- end }}
