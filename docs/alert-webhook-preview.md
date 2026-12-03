# Loopback alert admission preview

This is a single-process, local-only HTTP admission preview, not a production
webhook gateway or an automatic investigation worker. Select a trusted native
CLI, private spool and shared bearer token file. Do not expose the Python
HTTP server directly to the network. Production ingress still needs an authenticated
TLS gateway, managed source-to-scope policy, quotas, bounded request deadlines,
rate limits and independent review. The server remains loopback-only even
when mutual TLS is enabled.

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
command and independently selected read profile, or explicitly invoke the
[one-shot RCA worker](alert-worker-preview.md). The receiver does not
automatically run that command or consume its results.

## Optional pinned mutual TLS

For a same-host Alertmanager or disposable test, retain the private token
and add **all four** options to the receiver command above:

```bash
--tls-cert-file /secure/receiver.pem \
--tls-key-file /secure/receiver.key \
--tls-client-ca-file /secure/client-ca.pem \
--tls-client-sha256 "$(openssl x509 -in /secure/alertmanager.pem -outform DER | sha256sum | cut -d' ' -f1)"
```

Use a private regular server key (0600), a receiver certificate valid for
127.0.0.1, and a distinct client certificate with client-auth usage. The server
requires TLS 1.2 or higher, verifies the client chain against the configured
CA, pins the exact client leaf SHA-256 and checks the bearer token. A mutually
trusted CA alone is insufficient: a second client signed by that same CA is
rejected before any HTTP request or planner call. Scope is fixed by the
operator's three target flags, never supplied by the certificate or alert.
There is no fallback to plaintext after any failed handshake.

For example, in a same-network-namespace Alertmanager, the corresponding
receiver can be configured as follows (see the
[official Alertmanager configuration reference](https://prometheus.io/docs/alerting/latest/configuration/);
test with the deployed Alertmanager version):

```yaml
route:
  receiver: sre-native
  group_by: [cluster, namespace, deployment]
receivers:
  - name: sre-native
    webhook_configs:
      - url: https://127.0.0.1:8087/alerts
        send_resolved: false
        http_config:
          follow_redirects: false
          authorization:
            type: Bearer
            credentials_file: /secure/alert-token
          tls_config:
            ca_file: /secure/receiver-ca.pem
            cert_file: /secure/alertmanager.pem
            key_file: /secure/alertmanager.key
```

Every group member must carry the configured cluster, namespace and deployment
labels; truncated, resolved-only or cross-target groups are not admitted.
A successful response in TLS mode has `transport_peer_authenticated: true`;
plain loopback mode has `false`. This is **only about the current TLS
connection**: neither an old spool directory nor a replayed response proves
the origin of historical bytes. The original plan, delivery, evidence and
RCA still deny provenance authentication and execution authority. Use a
separate private spool per source policy; rotate keys/pins by stopping and
restarting the receiver with the new operator-reviewed configuration.

## Verification and limitations

Use one receiver per trusted local spool. No multi-host concurrency, crash
reconciliation, retention, durable worker, durable signed
producer provenance, or resolved lifecycle is implemented. The pinned
certificate authenticates a live transport peer, not the accuracy or
provenance of alert content. Bearer-only admission provides no peer identity. Hidden staging
directories after process interruption require operator inspection. Real Alertmanager-to-Kind failure and recovery remains an acceptance gate.

The plain HTTP unit tests substitute a planner. The additional opt-in tests
start the actual receiver as a subprocess and invoke an exact built native
Go CLI. They generate an ephemeral test CA, establish real TLS connections,
reject absent/wrong/same-CA-wrong client certs and wrong bearer/scope, preserve
exact alert/plan bytes, then run the existing separate read-only investigation
and review commands against loopback HTTP fixtures (three reads, no writes).
The installed RCA CLI also exercises the one-shot worker against those
fixtures with its own three reads and rejects repeat consumption.

```bash
SRE_ALERT_WEBHOOK_CLI=/tmp/sre-agent SRE_ALERT_RCA_CLI=/secure/venv/bin/agentic-aiops \
  python -m pytest -v \
  tests/test_alert_webhook.py tests/test_alert_webhook_native.py -k 'not real_alertmanager'
# Separate Linux/Docker lab: genuine Alertmanager sends the webhook, but the
# alert submitted via its API is still synthetic.
SRE_ALERT_WEBHOOK_CLI=/tmp/sre-agent SRE_ALERTMANAGER_IMAGE=prom/alertmanager:v0.28.1 \
  python -m pytest -v tests/test_alert_webhook_native.py -k real_alertmanager
```

The Go contract workflow requires both checks on its exact event commit.
The separate disposable Alertmanager check uses host networking with a
loopback-only API on port 19093; only the test client credential is mounted.
It is not a production deployment or actual Kubernetes incident. The
receiver has a socket inactivity timeout, not a hard total request deadline,
and the single worker can be delayed by a slow client. Production exposure
and lifecycle orchestration remain out of scope.
