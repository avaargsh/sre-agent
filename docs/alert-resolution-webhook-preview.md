# Optional resolved webhook admission preview

The default receiver is still firing-only. To admit a resolved notification,
stop the receiver and explicitly select one existing firing delivery. Use a
separate private journal outside the firing spool. Restart the same loopback
receiver with its existing target, token, native CLI and optional pinned mTLS
settings, adding both options:

```bash
--resolution-delivery /secure/alerts/delivery-REPLACE_WITH_DELIVERY_SHA256 \
--resolution-journal /secure/resolution-journal
```

Both roots must be private, separate directories. The selected firing
directory must be a direct child of the configured spool. A resolved POST
to the same /alerts endpoint passes the existing token, transport and body
checks before association. The receiver checks the selected firing/plan
bytes against the directory identity, freezes them with the received
notification, and invokes the existing resolution verifier and journal.
Matching first publication returns HTTP 202 RECORDED; identical replay
returns HTTP 200 REUSED. Invalid or mismatched notification data returns
422; unavailable or changed selected storage, plan replay failure and
journal errors return 503. No source, recovery, root-cause, retry or
execution authority is conferred, and no investigation is started.

This opt-in preview pins one historical delivery, not an active-episode
index. It cannot automatically select the newest firing, handle mixed
groups or close incidents. Reconfigure under operator control between
episodes. Do not enable send_resolved for an unrestricted production
receiver based on this preview. Actual Alertmanager resolved delivery,
native planner integration, concurrent journal recovery and active-episode
ordering remain separate acceptance work. Local tests use actual loopback
HTTP and a deliberately substituted planner.
