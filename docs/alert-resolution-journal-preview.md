# Private resolved-notification journal preview

The journal records an explicitly supplied offline association. It does
not receive resolved webhooks, identify the active incident, close an
incident, release investigation claims, or prove service recovery.

```bash
install -d -m 0700 /secure/resolution-journal
python demo/go-observe/alert_resolution_journal.py \
  --firing /secure/firing.json --plan /secure/plan.json \
  --resolved /secure/resolved.json --native-cli /tmp/sre-agent \
  --cluster golden-aiops --namespace golden-demo --deployment checkout-api \
  --journal /secure/resolution-journal
```

The journal uses the existing offline resolution verifier on frozen input
bytes, including exact native firing-plan replay. Each record identifier
is SHA-256 over the domain-separated, ordered firing, plan and resolved
SHA-256 digests. The private root contains resolution-<record_sha256>/
with firing.json, plan.json, resolved.json and receipt.json. All files
are staged privately, synced and published as one directory. The original
inputs are not modified. Different verified notification bytes get separate
records, not a state transition or replacement.

A first publication returns RECORDED; an exact repeat verifies all original
bytes, receipt and inventory before returning REUSED. Invalid association,
corrupt artifacts, symlinks and preexisting claims return UNKNOWN (exit 3)
without a successful receipt. The exclusive local claim is removed only
after successful publication or reuse; an interruption or failed claimed
operation may leave it for operator inspection. Do not blindly remove
claims. Use a trusted private local filesystem and cooperating publishers;
this is not an adversarial storage trust root, signed audit log, distributed
transaction, automatic recovery mechanism or active-episode lifecycle.
All source, recovery, root-cause, retry and execution authority flags remain
false. Local tests use a native planner double. Actual resolved producer
delivery and real native/Kind integration remain acceptance work.
