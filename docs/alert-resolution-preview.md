# Offline alert resolution association

The receiver still accepts firing alerts only. This command is an opt-in
offline comparison of a separately retained complete firing notification,
its original frozen native plan, and a complete resolved notification. It
does not implement the resolved webhook endpoint, mutate a spool or incident
state, release claims, or authorize retry.

```bash
python demo/go-observe/alert_resolution.py \
  --firing /secure/firing.json --plan /secure/plan.json \
  --resolved /secure/resolved.json --native-cli /tmp/sre-agent \
  --cluster golden-aiops --namespace golden-demo --deployment checkout-api
```

Use a trusted absolute native CLI, independent operator scope, and private
local original files. Both notifications must explicitly report zero
truncated alerts. This conservative preview requires all firing members in
the first group and all resolved members in the second. Group key, exact
member fingerprint set, complete member labels and normalized RFC3339
start instants (nanosecond precision) must match. Every resolved end instant
must strictly follow its own start. Mixed or partial groups and stale
resolution for another start instant fail closed. The native CLI must
regenerate the exact firing plan from frozen firing bytes.

Exit 0 emits RESOLUTION_NOTIFICATION_MATCHED with three SHA-256 digests
and member count; exit 3 emits UNKNOWN and no success JSON. Matching is
only an association of supplied notifications. A delayed notification can
match a historical episode; this command does not know which episode is
currently active, prove chronology of delivery, establish trusted producer
provenance or verify SLI recovery. All authority flags remain false.
A durable lifecycle journal and actual resolved webhook acceptance remain
separate work. The local tests deliberately substitute the native planner.
