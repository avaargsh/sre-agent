# Loopback alert admission preview

This is a single-process, local-only HTTP admission preview, not a production
webhook gateway or an automatic investigation worker. Select a trusted native
CLI, private spool and shared bearer token file. Do not expose the Python
HTTP server directly to the network. Production ingress needs an authenticated
TLS proxy, explicit source-to-scope policy, quotas, timeout/rate limits and
independent review.

```bash
go build -o /tmp/sre-agent ./cmd/sre-agent
install -d -m 0700 /tmp/sre-alert-spool
# Provision /secure/alert-token separately (mode 0600).
python demo/go-observe/alert_webhook.py \
  --native-cli /tmp/sre-agent --spool /tmp/sre-alert-spool \
  --token-file /secure/alert-token --port 8087 \
  --cluster golden-aiops --namespace golden-demo --deployment checkout-api
```

POST exact Alertmanager JSON bytes to http://127.0.0.1:8087/alerts with
Content-Type application/json and Authorization Bearer <configured token>.
Body size is limited to 1 MiB; explicit Content-Length is required. The
operator-selected Go plan-alert command admits firing groups for the configured
scope. Rejected plans receive 422; unavailable or conflicting publication
receives 503. A successful first delivery receives 202 ACCEPTED; an exact
repeat of the raw payload and canonical plan receives 200 REUSED. A successful
receipt contains delivery_sha256 and raw_alert_sha256 and grants no authority.

The private spool contains delivery-<sha256>/alert.json and plan.json.
The two files are staged, synced and published as one directory. Preserve the
raw bytes; never edit them to retry. The delivery hash is an admission key,
not an incident ID or the separate investigate-alert delivery/profile key.
An operator may use these two files with the existing investigate-alert
command and independently selected read profile. The receiver does not
automatically run that command or consume its results.

Use one receiver per trusted local spool. No multi-host concurrency, crash
reconciliation, retention, durable worker, authenticated upstream Alertmanager
identity, or resolved lifecycle is implemented. Bearer admission alone does
not authenticate the alert producer or establish causality. Hidden staging
directories after process interruption require operator inspection. Real
Alertmanager/Go/Kind round-trip remains an acceptance gate.

Local tests use real loopback HTTP and a deliberately substituted planner;
they are not a native planner or Kubernetes acceptance result.
