{{/* With aptMirrors, http:// traffic goes to the nginx in the pod; the mirrors are reached directly. */}}
{{- define "kalafat.proxyEnv" -}}
{{- $http := .Values.proxy.http }}
{{- $no := list .Values.harbor.host }}
{{- if .Values.aptMirrors }}
{{- if $http }}{{ fail "aptMirrors cannot be combined with proxy.http; set only proxy.https" }}{{ end }}
{{- $http = "http://127.0.0.1:3128" }}
{{- range .Values.aptMirrors }}{{ $no = append $no (urlParse .).hostname }}{{ end }}
{{- end }}
{{- with .Values.proxy.noProxy }}{{ $no = append $no . }}{{ end }}
{{- with $http }}
- {name: HTTP_PROXY, value: {{ . | quote }}}
- {name: http_proxy, value: {{ . | quote }}}
{{- end }}
{{- with .Values.proxy.https }}
- {name: HTTPS_PROXY, value: {{ . | quote }}}
- {name: https_proxy, value: {{ . | quote }}}
{{- end }}
{{- if or $http .Values.proxy.https }}
- {name: NO_PROXY, value: {{ $no | uniq | join "," | quote }}}
- {name: no_proxy, value: {{ $no | uniq | join "," | quote }}}
{{- end }}
{{- end }}
