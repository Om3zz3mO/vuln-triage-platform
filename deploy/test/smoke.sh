#!/usr/bin/env bash
set -euo pipefail
NS=triage

kubectl -n $NS port-forward svc/vt-triage-api 8080:8080 >/tmp/pf.log 2>&1 &
PF=$!
trap 'kill $PF 2>/dev/null || true' EXIT
for _ in $(seq 1 20); do curl -fsS localhost:8080/healthz && break; sleep 1; done

post() { curl -fsS -X POST localhost:8080/findings -H 'Content-Type: application/json' -d "$1"; }

echo "== risky finding must be flagged by the model"
post '{"cve":"CVE-2099-0001","source":"manual","target":"ci","description":"Unauthenticated remote code execution in appliance gateway allows arbitrary commands.","cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H","cvss_score":9.8,"cwes":[]}' |
  tee /dev/stderr | jq -e '.action == "escalate" and .reason == "model_flag"'

echo "== benign finding must be dismissed"
post '{"cve":"CVE-2099-0002","source":"manual","target":"ci","description":"Cosmetic display issue in desktop viewer plugin causes minor crash with crafted local file.","cvss_vector":"CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N","cvss_score":2.5,"cwes":[]}' |
  tee /dev/stderr | jq -e '.action == "dismiss" and .reason == "model_dismiss"'

# probe NAME CLIENT_LABEL URL -> prints Succeeded or Failed
probe() {
  kubectl -n $NS apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $1
  labels: {vuln-triage/client: "$2"}
spec:
  restartPolicy: Never
  automountServiceAccountToken: false
  securityContext: {runAsNonRoot: true, runAsUser: 65532, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: probe
      image: scorer:ci
      imagePullPolicy: Never
      command: ["python", "-c", "import sys,time,urllib.request; time.sleep(10); urllib.request.urlopen(sys.argv[1], timeout=5)", "$3"]
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: ["ALL"]}}
EOF
  for _ in $(seq 1 60); do
    phase=$(kubectl -n $NS get pod "$1" -o jsonpath='{.status.phase}')
    if [[ $phase == Succeeded || $phase == Failed ]]; then echo "$phase"; return; fi
    sleep 2
  done
  echo Timeout
}

echo "== a labelled client reaches triage-api"
test "$(probe allowed true http://vt-triage-api:8080/healthz)" = Succeeded
echo "== an unlabelled pod cannot reach the scorer"
test "$(probe blocked false http://vt-scorer:8000/healthz)" = Failed
echo "smoke test passed"