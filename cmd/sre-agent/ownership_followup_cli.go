package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/avaargsh/sre-agent/internal/alertintake"
	"github.com/avaargsh/sre-agent/internal/evidence"
	"github.com/avaargsh/sre-agent/internal/observe"
)

// Invoke only against operator-selected, previously reviewed alert evidence.
// The ownership read profile is explicit; offline replay has no source flags.
func ownershipFollowup(args []string, offline bool, stdout, stderr io.Writer) int {
	return linkedFollowup(args, offline, false, stdout, stderr)
}

func serviceTopologyFollowup(args []string, offline bool, stdout, stderr io.Writer) int {
	return linkedFollowup(args, offline, true, stdout, stderr)
}

func linkedFollowup(args []string, offline, service bool, stdout, stderr io.Writer) int {
	name := "followup-alert-ownership"
	if offline {
		name = "verify-alert-ownership-followup"
	}
	if service {
		name = "followup-alert-service"
		if offline {
			name = "verify-alert-service-topology"
		}
	}
	flags := flag.NewFlagSet(name, flag.ContinueOnError)
	flags.SetOutput(stderr)
	alertFile := flags.String("alert-file", "", "original alert")
	planFile := flags.String("plan", "", "frozen plan")
	bundleFile := flags.String("bundle", "", "native v1 evidence")
	readinessFile := flags.String("followup", "", "canonical readiness follow-up")
	query := flags.String("expected-query", "", "operator-approved PromQL")
	var target alertintake.Target
	flags.StringVar(&target.Cluster, "cluster", "", "operator cluster")
	flags.StringVar(&target.Namespace, "namespace", "", "operator namespace")
	flags.StringVar(&target.Deployment, "deployment", "", "operator Deployment")
	var reportFile, kube, tokenPath, caPath *string
	var ownerFile, selectorText *string
	var serviceProfile observe.ServiceEndpointsConfig
	if service {
		ownerFile = flags.String("ownership", "", "canonical ownership follow-up")
		flags.StringVar(&serviceProfile.Target.Name, "service", "", "operator-selected Service")
		flags.StringVar(&serviceProfile.Target.UID, "service-uid", "", "independently selected Service UID")
		flags.IntVar(&serviceProfile.ExpectedTargetPort, "expected-target-port", 0, "operator-approved numeric targetPort")
		selectorText = flags.String("expected-selector", "", "operator-approved key=value selector")
	}
	var timeout *time.Duration
	if offline {
		if service {
			reportFile = flags.String("service-topology", "", "canonical Service topology report")
		} else {
			reportFile = flags.String("ownership", "", "canonical ownership follow-up")
		}
	} else {
		kube = flags.String("kube-api", "", "operator Kubernetes endpoint")
		tokenPath = flags.String("kube-token-file", "", "read-only token")
		caPath = flags.String("ca-file", "", "optional source CA PEM")
		timeout = flags.Duration("timeout", 15*time.Second, "bounded ownership deadline")
	}
	if flags.Parse(args) != nil || len(flags.Args()) != 0 || *alertFile == "" || *planFile == "" || *bundleFile == "" || *readinessFile == "" ||
		strings.TrimSpace(*query) == "" || len(*query) > 512 || target.Cluster == "" || target.Namespace == "" || target.Deployment == "" ||
		(offline && *reportFile == "") || (!offline && (*kube == "" || *timeout <= 0 || *timeout > 30*time.Second)) {
		return 2
	}
	if service {
		var err error
		serviceProfile.Target.Namespace = target.Namespace
		serviceProfile.ExpectedSelector, err = parseExpectedSelector(*selectorText)
		if err != nil || *ownerFile == "" || serviceProfile.Target.Name == "" || serviceProfile.Target.UID == "" || serviceProfile.ExpectedTargetPort < 1 || serviceProfile.ExpectedTargetPort > 65535 {
			return 2
		}
	}
	raw, err := boundedAlertFile(*alertFile, alertintake.MaxAlertBytes)
	if err != nil {
		return alertEvidenceUnknown(stderr, "alert unavailable")
	}
	plan, err := boundedAlertFile(*planFile, alertintake.MaxPlanBytes)
	if err != nil {
		return alertEvidenceUnknown(stderr, "plan unavailable")
	}
	bundle, err := boundedAlertFile(*bundleFile, evidence.MaxBundleBytes)
	if err != nil {
		return alertEvidenceUnknown(stderr, "bundle unavailable")
	}
	a, err := reviewedReadinessAnchor(raw, plan, bundle, target, *query)
	if err != nil {
		return alertEvidenceUnknown(stderr, "invalid first-round evidence")
	}
	var r observe.ReadinessFollowup
	if readCanonicalFollowup(*readinessFile, &r) != nil || observe.VerifyReadinessFollowup(a, r) != nil {
		return alertEvidenceUnknown(stderr, "invalid readiness parent")
	}
	var o observe.OwnershipFollowup
	if service {
		if readCanonicalFollowup(*ownerFile, &o) != nil || observe.VerifyOwnershipFollowup(a, r, o) != nil {
			return alertEvidenceUnknown(stderr, "invalid ownership parent")
		}
		var v observe.ServiceTopologyFollowup
		if offline {
			if readCanonicalFollowup(*reportFile, &v) != nil || observe.VerifyServiceTopology(a, r, o, serviceProfile, v) != nil {
				return alertEvidenceUnknown(stderr, "Service topology binding rejected")
			}
		} else {
			token, hc, err := sourceAccess(*tokenPath, *caPath, *timeout)
			if err != nil {
				fmt.Fprintln(stderr, err)
				return 2
			}
			serviceProfile.KubernetesURL = *kube
			serviceProfile.BearerToken = token
			serviceProfile.Client = hc
			ctx, cancel := context.WithTimeout(context.Background(), *timeout)
			defer cancel()
			v, err = observe.CollectServiceTopology(ctx, serviceProfile, a, r, o)
			if err != nil {
				return alertEvidenceUnknown(stderr, "Service topology source unavailable, ineligible or changed")
			}
		}
		if json.NewEncoder(stdout).Encode(v) != nil {
			return 1
		}
		return 0
	}
	if offline {
		if readCanonicalFollowup(*reportFile, &o) != nil || observe.VerifyOwnershipFollowup(a, r, o) != nil {
			return alertEvidenceUnknown(stderr, "ownership binding rejected")
		}
	} else {
		token, hc, err := sourceAccess(*tokenPath, *caPath, *timeout)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		ctx, cancel := context.WithTimeout(context.Background(), *timeout)
		defer cancel()
		o, err = observe.CollectOwnershipFollowup(ctx, observe.Config{KubernetesURL: *kube, KubernetesBearerToken: token, Client: hc}, a, r)
		if err != nil {
			return alertEvidenceUnknown(stderr, "ownership source unavailable, ineligible or changed")
		}
	}
	if json.NewEncoder(stdout).Encode(o) != nil {
		return 1
	}
	return 0
}

// Exact canonical bytes reject ignored keys, aliases, duplicate fields,
// explicit nulls and missing authority flags.
func readCanonicalFollowup(path string, dst any) error {
	raw, err := boundedAlertFile(path, 1<<20)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(raw, dst); err != nil {
		return err
	}
	canonical, err := json.Marshal(dst)
	if err != nil || !bytes.Equal(append(canonical, '\n'), raw) {
		return fmt.Errorf("noncanonical follow-up")
	}
	return nil
}
