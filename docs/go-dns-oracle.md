# G2h — Real isolated client DNS failure with direct-IP control

**Draft-only, read-only SRE observation, no production-root-cause or automated remediation claim.** This is stacked on G2g [PR #4](https://github.com/avaargsh/sre-agent/pull/4) and intentionally separated into a smaller PR for independent review.

## Test design and authority boundaries

One disposable kind cluster contains a healthy checkout Service on port 8080, and **two separate one-shot client Pods** executing the exact same Python probe:

- `dns-good`: Kubernetes `dnsPolicy: ClusterFirst`. It must resolve `checkout-api.golden-demo.svc.cluster.local`, and both domain-name HTTP and direct ClusterIP HTTP must return 200.
- `dns-bad`: test-admin-injected `dnsPolicy: None`, `dnsConfig.nameservers: [127.0.0.1]`, `timeout=1` and `attempts=1`. It must fail hostname resolution while a direct request to the **same live Service ClusterIP** succeeds with HTTP 200. A domain failure *plus* direct IP failure is **UNKNOWN**, not DNS-only diagnosis.

The experiment therefore isolates a **client-specific resolver misconfiguration**, not a cluster-wide CoreDNS outage, CNI bug, EndpointSlice-controller failure, or production DNS root cause.

The SRE observer has only GET access to `pods/dns-good`, `pods/dns-bad` and their logs. It cannot create/patch Pods, use `pods/exec`, read Secrets or list arbitrary Pods. The probe Pods themselves have `automountServiceAccountToken: false`, never use Kubernetes credentials, and only emit a frozen JSON log.

`diagnose-dns` accepts the log; it never receives the admin's fault label, Pod spec or separately collected witness. It derives only one of:

- `HEALTHY_NAME_AND_IP` — DNS resolution and both HTTP paths succeed;
- `DNS_FAILURE_WITH_IP_REACHABLE` — hostname lookup fails but direct-IP HTTP succeeds;
- `UNKNOWN` — contradictory, incomplete or insufficient evidence; no specific root-cause assertion.

The independent `evaluate-dns` gate then compares the observer's reports to test-admin-frozen raw Service/POD specs and two admin-captured probe logs. It checks the exact source-byte SHA-256 digests, Service ClusterIP and namespace, Pod identity, Pod completion, both Pod environment targets, expected real DNS policies, in-pod `/etc/resolv.conf`, and observer/admin source byte equality. A successful score is narrowly `MATCHED_ISOLATED_DNS_FAULT`, with `production_causality_verified=false`.

### Reproduce with disposable kind only

```bash
kind create cluster --name golden-dns
bash demo/go-dns/run-kind.sh
kind delete cluster --name golden-dns
```

The script creates only disposable test Pods and does not change any production resource. CI [go-dns-kind.yml](../.github/workflows/go-dns-kind.yml) runs the same experiment and uploads original test-admin Pod specs, original logs, separate read-only log captures, observations, and the evaluator result.

The negative cases deliberately forge the classifier label, the observer's target IP, the admin Pod DNS nameserver (including a matching recomputed SHA), and contradictory DNS/direct-IP evidence. Each must exit 3 / UNKNOWN without producing any evaluation file.

## Limitations and next gates

This single known-configuration fault cannot determine whether a production DNS incident stems from CoreDNS, upstream forwarding, local resolver, CNI egress, NetworkPolicy, application caching or other causes. The deterministic Go diagnostic is **not an LLM/GRPO SRE Agent model evaluation**. The test-admin is a trusted lab operator, not a cryptographically authenticated truth authority. SHA-256 only binds local file bytes; it does **not** attest to the source cluster, observation identity, ACP approval or execution epoch. A malicious source controlling all files and digests remains out of scope.

The inference is narrow and fail-closed; no agent-initiated writes, repairs, cross-namespace privileges or production changes. G0/G1/G2a/G2b stacked merge order, independent security review, historic four-repo acceptance and signed evidence remain open. **Keep PR Draft.**


## Raw DNS response evidence (v1 probe extension)

The current client-resolver lab now also issues a bounded A/IN UDP query to the first nameserver in the Pod's captured `/etc/resolv.conf`. It records the transaction ID, resolver IP, question name/type, raw response bytes, SHA-256, RCODE and parsed IPv4 answers. The native observer verifies the response transaction, pinned question, packet structure, digest and consistency with the resolver lookup. NXDOMAIN (RCODE 3), SERVFAIL (RCODE 2), NOERROR/NODATA, timeout, connection refused and other transport failures have distinct observations. The additive `transport_error_kind` enum is optional so historical v1 evidence remains replayable; a missing DNS response is never treated as NXDOMAIN.

This remains a client-resolver experiment. An NXDOMAIN packet proves only the response received by the Pod; it does not identify which upstream component generated it. Attribution to a dedicated upstream server requires a separate upstream query-log witness and an independent same-Pod before/during/after lab. The current scenario does not claim that evidence or a production DNS root cause.


## Answer-section and CNAME evidence (additive v1 metadata)

The DNS wire parser now preserves the Answer-section RR count and each record's owner, type, class, and relevant A address or CNAME target. It follows only a bounded, unambiguous CNAME chain rooted at the pinned question, rejects CNAME cycles, conflicting targets and unrelated A/CNAME owners, and rejects an A answer accompanying a non-zero RCODE. A CNAME-only response is not called NODATA: the system resolver may have followed the alias in a later exchange, while a failed lookup is classified separately from a genuinely empty Answer section. The additive `answer_metadata_version=dns-answer/v1` marker lets older `sre.dns-wire/v1` records without these fields remain replayable; the raw packet remains authoritative.

The A-address projection is sorted and deduplicated in both implementations; `answer_count` and `answer_records` still retain duplicate resource records in packet order. The UDP receiver reads one byte beyond the 4096-byte validation limit to reject oversized datagrams instead of accepting a truncated valid-looking prefix. An oversized or malformed packet is invalid response evidence, not a timeout or a verified DNS RCODE.

## Controlled loopback upstream experiment (component acceptance only)

Run the dependency-free lab in an isolated local process:

```bash
proof_dir="$(mktemp -d)"
python demo/go-dns/upstream_lab.py --out "$proof_dir/proof.json"
python demo/go-dns/upstream_witness.py --proof "$proof_dir/proof.json" > "$proof_dir/receipt.json"
python -m unittest discover -s tests -p test_dns_upstream_lab.py -v
```

The same caller process sends real UDP A queries to a fixed loopback forwarder
(which rewrites transaction IDs), which in turn queries a fixed upstream socket.
Only the upstream response mode changes: A → NXDOMAIN → A. A real HTTP server
remains available by IP throughout; the caller uses the returned A address and
original Host header for the DNS-dependent request, and does not attempt that
request during NXDOMAIN. The independent reviewer recomputes DNS metadata from
the frozen packets, binds both transactions and endpoints, checks separate
forwarder/upstream/HTTP logs, and requires all three phases. Receipt SHA-256
binds the original proof bytes. The CI component job uploads the capture and
receipt, and a separate job independently replays the downloaded capture.

This deliberately uses test-owned UDP and HTTP sockets on 127.0.0.1, not
CoreDNS, the OS resolver, Kubernetes, or a live Pod. The witnesses are captured
within the same local lab process (separate observation points, not independent
trust domains). It does not establish source authenticity, production causality,
execution authority, or live Kind recovery. The upstream-DNS fault catalog
entry remains synthetic until the dedicated CoreDNS/Kind experiment below
is executed and independently accepted. Do not change cluster-wide DNS or
promote training or production claims from this component receipt.


## Dedicated CoreDNS/Kind upstream experiment (execution gate still open)

The implementation now provides an additional, separately gated experiment:

```bash
kind create cluster --name golden-dns-upstream
proof_dir="$(mktemp -d)"
sha="$(git rev-parse HEAD)"
python demo/go-dns/run_kind_upstream.py --expected-sha "$sha" --out "$proof_dir/proof.json"
python demo/go-dns/kind_upstream_witness.py --expected-sha "$sha" --proof "$proof_dir/proof.json" > "$proof_dir/receipt.json"
kind delete cluster --name golden-dns-upstream
```

Only run in a dedicated disposable Kind cluster. The test-admin runner obtains
its own temporary kubeconfig from **that named Kind cluster**, never from the
current kubectl context, and exclusively creates the `sre-upstream-dns`
namespace. It refuses an existing namespace. The four test-owned Pods
(client, dedicated CoreDNS, UDP upstream and HTTP backend) mount no
ServiceAccount token, run non-root with no privilege escalation, and use
immutable script/Corefile ConfigMaps. All containers drop ALL Linux
capabilities; only the dedicated CoreDNS forwarder adds NET_BIND_SERVICE
because the pinned upstream /coredns binary carries that file capability
and otherwise fails exec with EPERM. The forwarder still listens on 1053;
client, UDP upstream and HTTP backend add no capabilities. This exception
is limited to the disposable forwarder, and the witness requires the exact
container security context. There is no modification of
`kube-system`, cluster-wide DNS, the default resolver, or any production
resource. The isolated CoreDNS image is version-pinned (not digest-pinned)
and forwards only to the fixed upstream Pod IP; caching is not configured.

The admin switches the upstream's atomically replaced phase file
before → during → after. The same long-lived client **Pod** runs one explicit
A/IN UDP query per phase to the same CoreDNS Pod, then direct ClusterIP
HTTP and, if resolved, HTTP with the original Host header to the returned A
address. Each phase executes a new Python process inside the same Pod;
this is not an OS resolver or application DNS-cache experiment. The expected
RCODE is 0/3/0, direct HTTP is 200/200/200, DNS-dependent HTTP is 200/0/200
(0 means not attempted). A healthy backend must remain reachable throughout.

The frozen proof contains Pod status/spec snapshots before and after every
phase, the HTTP Service, dedicated Corefile/config version, exact script
ConfigMap contents, original DNS and HTTP server JSON-lines logs, and the
client's raw DNS response and projection. The independent replay validates
the unchanged Pod UIDs/IPs/container IDs/image IDs/start times and zero
restarts, Service UID/IP, mounted scripts, upstream peer address (CoreDNS
Pod), both DNS transactions and complete answer projections, and backend
HTTP witness (client Pod IP, phase, Host, path, status and body). An extra
or missing query, wrong peer, replaced Pod, changed Corefile, failed
direct-IP request, or missing recovery fails closed. The workflow uploads
the producer proof and pinned receipt; a separate job checks the receipt
hash and independently replays the frozen proof at the exact workflow SHA.

`MATCHED_KIND_UPSTREAM_DNS_EVIDENCE` is a **contract match**, not source
attestation: a synthetic fixture can satisfy the contract, so the
receipt explicitly keeps `live_kind_verified=false`,
`source_authenticated=false`, `production_causality_verified=false` and
`execution_authorized=false`. A trusted live workflow run and independent
acceptance of its artifacts are required before any catalog promotion.
Local unit tests use labeled synthetic Kubernetes snapshots and real
loopback sockets for the node implementation; neither is a live Kind run.


### Revision- and run-bound evidence delivery

The producer and reviewer now require an independently selected full
`--expected-sha`. They reject a dirty or untracked checkout, hidden Git index
flags, a mismatched HEAD, or a checkout that changes during capture/replay.
The proof destination must be new and outside the checkout; publishing is
staged, synced and create-only. The proof embeds the actual commit and tree
plus the selected run ID/attempt (both null for a manual local run).

For hosted CI, both jobs receive `GITHUB_SHA`, `GITHUB_RUN_ID` and
`GITHUB_RUN_ATTEMPT`. Artifact names include all three; rerun the **entire**
workflow, not just a failed replay job, to avoid mixing attempts. The
`sre.kind-upstream-dns-receipt/v2` binds the raw proof digest and source
revision. The reviewer requires a separately supplied receipt digest and
compares the delivered receipt byte-for-byte against fresh reconstruction.
Even recalculating the digest of a forged receipt cannot bypass that check.

To review a downloaded CI artifact in a clean checkout of the independently
selected exact revision, obtain the run/attempt and receipt SHA-256 from
the trusted producer run/job output (do not compute the pin from the
downloaded unreviewed artifact):

```bash
python demo/go-dns/kind_upstream_witness.py \
  --expected-sha "$RUN_SHA" --run-id "$RUN_ID" --run-attempt "$RUN_ATTEMPT" \
  --proof /delivery/proof.json --receipt /delivery/receipt.json \
  --expected-receipt-sha256 "$RECEIPT_PIN"
```

Missing revision metadata, different commit/tree/run/attempt, duplicate
JSON keys, symlink/nonregular input, wrong pin, forged receipt or altered
proof are rejected with exit 3 and no success stdout. Legacy unpinned v1
files are not accepted as delivery evidence. Unit fixtures can still
exercise the underlying content-only reviewer. Pins do not authenticate
GitHub, Kind, the admin, the cluster, or time; the v2 receipt explicitly
records `promotion_status=PENDING_INDEPENDENT_LIVE_ACCEPTANCE` and
`training_admission_authorized=false`. The existing test-only DNS
holdout remains unchanged and no Episode is exported or promoted.

### Real CoreDNS component test (no Kubernetes)

An optional loopback-only component runner executes the **actual CoreDNS
1.11.3 binary** instead of the Python forwarder. Obtain the official binary
and verify the release archive against the publisher's separate checksum;
supply the independently selected executable SHA-256 (not a hash obtained
from an unreviewed executable). Run in a clean exact checkout:

```bash
sha="$(git rev-parse HEAD)"
proof_dir="$(mktemp -d)"
python demo/go-dns/coredns_component.py capture \
  --binary /verified/coredns --expected-binary-sha256 "$COREDNS_BINARY_SHA256" \
  --expected-sha "$sha" --out "$proof_dir/proof.json"
python demo/go-dns/coredns_component.py review \
  --expected-binary-sha256 "$COREDNS_BINARY_SHA256" --expected-sha "$sha" \
  --proof "$proof_dir/proof.json" > "$proof_dir/receipt.json"
SRE_COREDNS_COMPONENT_BIN=/verified/coredns \
  SRE_COREDNS_COMPONENT_SHA256="$COREDNS_BINARY_SHA256" \
  python -m unittest discover -s tests -p test_dns_coredns_component.py -v
```

The runner executes a private copy of the hash-checked executable,
listens only on dynamically allocated loopback ports, and forwards the
single test name to the real controlled UDP upstream. It retains Corefile,
process startup log, binary/version identity, original upstream and client
DNS packets and HTTP witnesses. Offline replay compares both DNS transaction
projections, not complete byte equality: CoreDNS may rewrite the ID or
compression encoding. No cluster DNS or OS resolver configuration changes.
The receipt verdict `MATCHED_COREDNS_LOOPBACK_EVIDENCE` is not a trusted
source attestation, a real Kind or Pod data-plane acceptance, production
causality, training admission, or execution authority. This component
test does not replace the dedicated Kind producer/replay gate.
