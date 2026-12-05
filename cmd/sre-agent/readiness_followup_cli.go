package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/avaargsh/sre-agent/internal/alertintake"
	"github.com/avaargsh/sre-agent/internal/evidence"
	"github.com/avaargsh/sre-agent/internal/observe"
)

func reviewedReadinessAnchor(raw, plan, bundle []byte, target alertintake.Target, query string) (observe.ReadinessAnchor, error) {
	var a observe.ReadinessAnchor
	reviewed, err := reviewLinkedEvidence(raw, plan, bundle, target, query)
	if err != nil {
		return a, err
	}
	var doc map[string]any
	if err = json.Unmarshal(bundle, &doc); err != nil {
		return a, err
	}
	for _, rawItem := range exactArray(doc["evidence"]) {
		item := exactObject(rawItem)
		if exactText(item, "source") != "kubernetes" {
			continue
		}
		attrs := exactObject(item["attributes"])
		// Values already passed the exact native v1 counter and Pod checks.
		generation, err := strconv.ParseInt(exactText(attrs, "generation"), 10, 64)
		if err != nil {
			return a, err
		}
		observed, err := strconv.ParseInt(exactText(attrs, "observed_generation"), 10, 64)
		if err != nil {
			return a, err
		}
		desired, err := strconv.Atoi(exactText(attrs, "desired_replicas"))
		if err != nil {
			return a, err
		}
		ready, err := strconv.Atoi(exactText(attrs, "ready_replicas"))
		if err != nil {
			return a, err
		}
		stamp, err := time.Parse(time.RFC3339Nano, exactText(attrs, "observed_at"))
		if err != nil {
			return a, err
		}
		var pods []observe.PodIdentity
		if err := json.Unmarshal([]byte(exactText(attrs, "pods_json")), &pods); err != nil {
			return a, err
		}
		return observe.ReadinessAnchor{
			IncidentID: reviewed.IncidentID, BundleSHA256: reviewed.CanonicalBundleSHA256, EvidenceID: exactText(item, "evidence_id"),
			Namespace: target.Namespace, Deployment: target.Deployment, DeploymentUID: exactText(attrs, "uid"),
			DeploymentRV: exactText(attrs, "resource_version"), Generation: generation, ObservedGeneration: observed,
			Desired: desired, Ready: ready, ObservedAt: stamp, Pods: pods,
		}, nil
	}
	return a, fmt.Errorf("missing Kubernetes anchor")
}

// The offline path cannot contact any source. The live path has an explicit
// operator-owned read profile; no source URI or scope comes from candidate text.
func readinessFollowup(args []string, offline bool, stdout, stderr io.Writer) int {
	name := "followup-alert-readiness"
	if offline {
		name = "verify-alert-readiness-followup"
	}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	alertFile := flags.String("alert-file", "", "original alert")
	planFile := flags.String("plan", "", "frozen plan")
	bundleFile := flags.String("bundle", "", "native v1 evidence")
	query := flags.String("expected-query", "", "operator-approved PromQL")
	var target alertintake.Target
	flags.StringVar(&target.Cluster, "cluster", "", "operator cluster")
	flags.StringVar(&target.Namespace, "namespace", "", "operator namespace")
	flags.StringVar(&target.Deployment, "deployment", "", "operator Deployment")
	var reportFile, kube, tokenPath, caPath *string
	var timeout *time.Duration
	if offline {
		reportFile = flags.String("followup", "", "canonical follow-up JSON")
	} else {
		kube = flags.String("kube-api", "", "operator Kubernetes endpoint")
		tokenPath = flags.String("kube-token-file", "", "read-only token")
		caPath = flags.String("ca-file", "", "optional source CA PEM")
		timeout = flags.Duration("timeout", 15*time.Second, "bounded overall follow-up deadline")
	}
	if flags.Parse(args) != nil || len(flags.Args()) != 0 || *alertFile == "" || *planFile == "" || *bundleFile == "" ||
		strings.TrimSpace(*query) == "" || len(*query) > 512 || target.Cluster == "" || target.Namespace == "" || target.Deployment == "" ||
		(offline && *reportFile == "") || (!offline && (*kube == "" || *timeout <= 0 || *timeout > 30*time.Second)) {
		return 2
	}
	raw, err := boundedAlertFile(*alertFile, alertintake.MaxAlertBytes)
	if err != nil {
		return alertEvidenceUnknown(stderr, "alert file unavailable")
	}
	plan, err := boundedAlertFile(*planFile, alertintake.MaxPlanBytes)
	if err != nil {
		return alertEvidenceUnknown(stderr, "plan file unavailable")
	}
	bundle, err := boundedAlertFile(*bundleFile, evidence.MaxBundleBytes)
	if err != nil {
		return alertEvidenceUnknown(stderr, "bundle file unavailable")
	}
	anchor, err := reviewedReadinessAnchor(raw, plan, bundle, target, *query)
	if err != nil {
		return alertEvidenceUnknown(stderr, "invalid first-round evidence")
	}
	var report observe.ReadinessFollowup
	if offline {
		frozen, err := boundedAlertFile(*reportFile, 1<<20)
		if err != nil {
			return alertEvidenceUnknown(stderr, "follow-up unavailable")
		}
		if err := json.Unmarshal(frozen, &report); err != nil {
			return alertEvidenceUnknown(stderr, "invalid follow-up")
		}
		// Require canonical bytes, including exact names, all false authority
		// flags and no unknown fields or duplicated keys.
		canonical, err := json.Marshal(report)
		if err != nil || !bytes.Equal(append(canonical, '\n'), frozen) {
			return alertEvidenceUnknown(stderr, "noncanonical follow-up")
		}
		if err = observe.VerifyReadinessFollowup(anchor, report); err != nil {
			return alertEvidenceUnknown(stderr, "follow-up binding rejected")
		}
	} else {
		token, hc, err := sourceAccess(*tokenPath, *caPath, *timeout)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		defer cancel()
		report, err = observe.CollectReadinessFollowup(ctx, observe.Config{KubernetesURL: *kube, KubernetesBearerToken: token, Client: hc}, anchor)
		if err != nil {
			return alertEvidenceUnknown(stderr, "readiness source unavailable or changed")
		}
	}
	if err := json.NewEncoder(stdout).Encode(report); err != nil {
		return 1
	}
	return 0
}
