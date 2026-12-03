# One-shot local alert consumption preview

After the loopback receiver publishes a delivery directory, an operator can
explicitly select it for a read-only investigation. Use trusted absolute
native and installed Python CLI paths, and a separate private results
directory. Do not configure cluster endpoints, credentials or query from
the notification.

```bash
install -d -m 0700 /tmp/sre-alert-results
python demo/go-observe/alert_worker.py \
  --delivery /tmp/sre-alert-spool/delivery-REPLACE_WITH_ADMISSION_SHA \
  --results /tmp/sre-alert-results \
  --native-cli /tmp/sre-agent --rca-cli /secure/venv/bin/agentic-aiops \
  --cluster golden-aiops --namespace golden-demo --deployment checkout-api \
  --kube-api "$KUBE_API" --prometheus "$PROMETHEUS_URL" \
  --query 'max(checkout_request_latency_seconds)' \
  --ca-file "$KUBE_CA_PEM" --kube-token-file "$READER_TOKEN_FILE"
```

The worker recomputes the admission key from exact alert and plan bytes,
claims the delivery with an exclusive local directory, and freezes both
files. It calls existing investigate-alert, verify-alert-evidence and
render-rca commands, then the existing report binding verifier.
The operator supplies the scope/read profile separately. Only a complete
structurally reviewed result is published, in a new private result directory
with alert.json, plan.json, evidence.json, review.json, rca.json and
receipt.json (five file SHA-256 digests). The input spool is not modified.

The result status REVIEWED means structural review only, not independently
verified cause, recovery, source identity or action authority. A preexisting
result or claim is rejected; failure leaves the claim for operator inspection.
Do not blindly remove a claim or retry a failed investigation. This is a
single-local-filesystem, one-shot consumer, not a distributed scheduler,
persistent lifecycle service, crash reconciliation system or production
exactly-once guarantee. Keep parent directories trusted and private.
The unit tests use synthetic subprocess doubles. The opt-in native webhook
acceptance gate also exercises this worker using the built Go CLI and an
installed noneditable wheel against synthetic loopback HTTP source fixtures.
Actual Alertmanager-to-Kind fault and recovery acceptance remains required.
