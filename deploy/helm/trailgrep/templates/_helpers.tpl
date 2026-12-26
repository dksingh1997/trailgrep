{{/* Chart name, cut to the length Kubernetes allows for a label value. */}}
{{- define "trailgrep.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Release-qualified name used for every object. */}}
{{- define "trailgrep.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{/* Labels that select the pod. They must never change between upgrades. */}}
{{- define "trailgrep.selectorLabels" -}}
app.kubernetes.io/name: {{ include "trailgrep.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{/* Labels put on every object. */}}
{{- define "trailgrep.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "trailgrep.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{/* Name of the ServiceAccount the pod uses. */}}
{{- define "trailgrep.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "trailgrep.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* Name of the PersistentVolumeClaim for /var/lib/trailgrep. */}}
{{- define "trailgrep.claimName" -}}
{{- default (printf "%s-data" (include "trailgrep.fullname" .)) .Values.persistence.existingClaim -}}
{{- end -}}
