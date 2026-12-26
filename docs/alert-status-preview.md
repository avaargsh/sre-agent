# Inspect a local alert delivery

The worker status command is a read-only snapshot. It does not acquire a
claim, start investigation, release a claim or authorize retry.

```bash
python demo/go-observe/alert_status.py \
  --delivery /tmp/sre-alert-spool/delivery-REPLACE_WITH_ADMISSION_SHA \
  --results /tmp/sre-alert-results
```

- PENDING: valid admission byte binding; no claim or published result observed.
- HOLD: a private claim exists. It may represent active, failed or interrupted
  work. A claim alongside a published result also remains HOLD.
- REVIEWED: no claim, complete result, matching input and file SHA-256 values,
  and consistent structural alert-evidence/RCA projection.
- UNKNOWN (exit 3): missing, invalid, changed or inconsistent artifacts.

Other statuses exit 0; this is not a success verdict for diagnosis.
All statuses set retry_authorized, source_authenticated, root_cause_verified,
recovery_verified and execution_authorized to false. REVIEWED checks existing
local receipts, not a fresh native replay, trusted source or independent cause.
A competing consumer can change state immediately after inspection. Do not
use this command as a lock, lease or retry decision. Keep both roots private
and operator-controlled. There is no automatic claim recovery or resolved
alert lifecycle here. Inspect failures with the operator; preserve original
evidence. 
