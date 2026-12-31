package observe

import (
	"context"
	"fmt"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"time"
)

// The follow-up is a new, bounded observation, not a claim that Pod Ready
// conditions were identical during the first round (or that a probe failed).
const ReadinessFollowupSchema = "sre.alert-readiness-followup/v1"
const maxFollowupAge = 2 * time.Minute

type PodIdentity struct {
	UID   string `json:"uid"`
	Name  string `json:"name"`
	Phase string `json:"phase"`
}

type ReadinessAnchor struct {
	IncidentID, BundleSHA256, EvidenceID               string
	Namespace, Deployment, DeploymentUID, DeploymentRV string
	Generation, ObservedGeneration                     int64
	Desired, Ready                                     int
	ObservedAt                                         time.Time
	Pods                                               []PodIdentity
}

type PodReadiness struct {
	PodIdentity
	ResourceVersion string `json:"resource_version"`
	ReadyCondition  string `json:"ready_condition"`
}

type ReadinessFollowup struct {
	SchemaVersion       string         `json:"schema_version"`
	Status              string         `json:"status"`
	IncidentID          string         `json:"incident_id"`
	ParentBundleSHA256  string         `json:"parent_bundle_sha256"`
	ParentEvidenceID    string         `json:"parent_evidence_id"`
	Namespace           string         `json:"namespace"`
	Deployment          string         `json:"deployment"`
	DeploymentUID       string         `json:"deployment_uid"`
	DeploymentRV        string         `json:"deployment_resource_version"`
	PodListRV           string         `json:"pod_list_resource_version"`
	ObservedAt          string         `json:"observed_at"`
	Pods                []PodReadiness `json:"pods"`
	SourceAuthenticated bool           `json:"source_authenticated"`
	RootCauseVerified   bool           `json:"root_cause_verified"`
	RecoveryVerified    bool           `json:"recovery_verified"`
	ExecutionAuthorized bool           `json:"execution_authorized"`
}

type readinessPodList struct {
	Metadata podListMetadata `json:"metadata"`
	Items    []struct {
		Metadata struct {
			UID             string       `json:"uid"`
			Name            string       `json:"name"`
			Namespace       string       `json:"namespace"`
			ResourceVersion string       `json:"resourceVersion"`
			Labels          sourceLabels `json:"labels"`
		} `json:"metadata"`
		Status struct {
			Phase      string `json:"phase"`
			Conditions []struct {
				Type   string `json:"type"`
				Status string `json:"status"`
			} `json:"conditions"`
		} `json:"status"`
	} `json:"items"`
}

func validateReadinessAnchor(a ReadinessAnchor) error {
	// Only the deterministic zero-ready, Running-Pod candidate merits this
	// read. A healthy, stale, scaled-to-zero or ambiguous projection does not.
	if !nameOK(a.Namespace) || !nameOK(a.Deployment) || a.DeploymentUID == "" || len(a.DeploymentUID) > 128 || !boundedVersion(a.DeploymentRV) ||
		a.IncidentID == "" || len(a.BundleSHA256) != 64 || a.EvidenceID == "" || a.ObservedAt.IsZero() ||
		a.Generation <= 0 || a.Generation != a.ObservedGeneration || a.Desired <= 0 || a.Ready != 0 ||
		len(a.Pods) != a.Desired || len(a.Pods) > maxPods {
		return unknownf("ineligible readiness follow-up anchor")
	}
	projected := make([]map[string]string, 0, len(a.Pods))
	for _, p := range a.Pods {
		if p.Phase != "Running" || !podNameOK(p.Name) || len(p.UID) > 128 {
			return unknownf("invalid readiness Pod anchor")
		}
		projected = append(projected, map[string]string{"uid": p.UID, "name": p.Name, "phase": p.Phase})
	}
	if err := validatePodProjection(projected); err != nil {
		return unknownf("invalid readiness Pod anchor")
	}
	return nil
}

// The request sentinel "0" does not identify a concrete observed revision.
// Keep every other version opaque, as in the Service topology verifier.
func boundedVersion(v string) bool {
	return len(v) > 0 && len(v) <= 128 && v != "0" && strings.TrimSpace(v) == v
}

func VerifyReadinessFollowup(a ReadinessAnchor, r ReadinessFollowup) error {
	if err := validateReadinessAnchor(a); err != nil {
		return err
	}
	observed, err := time.Parse(time.RFC3339Nano, r.ObservedAt)
	if err != nil || r.ObservedAt != observed.UTC().Format(time.RFC3339Nano) || observed.Before(a.ObservedAt) || observed.Sub(a.ObservedAt) > maxFollowupAge ||
		r.SchemaVersion != ReadinessFollowupSchema || r.Status != "OBSERVED" ||
		r.IncidentID != a.IncidentID || r.ParentBundleSHA256 != a.BundleSHA256 || r.ParentEvidenceID != a.EvidenceID ||
		r.Namespace != a.Namespace || r.Deployment != a.Deployment || r.DeploymentUID != a.DeploymentUID ||
		r.DeploymentRV != a.DeploymentRV || !boundedVersion(r.PodListRV) ||
		r.SourceAuthenticated || r.RootCauseVerified || r.RecoveryVerified || r.ExecutionAuthorized ||
		len(r.Pods) != len(a.Pods) {
		return unknownf("mismatched readiness follow-up")
	}
	expected := make(map[string]PodIdentity, len(a.Pods))
	for _, p := range a.Pods {
		expected[p.UID] = p
	}
	last := ""
	for _, p := range r.Pods {
		if p.UID <= last || expected[p.UID] != p.PodIdentity || !boundedVersion(p.ResourceVersion) {
			return unknownf("readiness follow-up Pod identity mismatch")
		}
		last = p.UID
		switch p.ReadyCondition {
		case "True", "False", "Unknown", "Missing":
		default:
			return unknownf("invalid Ready condition")
		}
	}
	return nil
}

func CollectReadinessFollowup(ctx context.Context, c Config, a ReadinessAnchor) (ReadinessFollowup, error) {
	var result ReadinessFollowup
	if err := validateReadinessAnchor(a); err != nil {
		return result, err
	}
	clock := time.Now
	if c.Now != nil {
		clock = c.Now
	}
	now := clock().UTC()
	if now.Before(a.ObservedAt) || now.Sub(a.ObservedAt) > maxFollowupAge {
		return result, unknownf("readiness anchor outside follow-up window")
	}
	u, err := endpoint(c.KubernetesURL)
	if err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(ctx, maxCollectionDuration)
	defer cancel()
	hc := client(c)
	path := "/apis/apps/v1/namespaces/" + a.Namespace + "/deployments/" + a.Deployment
	readDeployment := func() (deployment, error) {
		var d deployment
		if err := getJSON(ctx, hc, u, path, c.KubernetesBearerToken, &d); err != nil {
			return d, err
		}
		if d.Metadata.Namespace != a.Namespace || d.Metadata.Name != a.Deployment || d.Metadata.UID != a.DeploymentUID ||
			d.Metadata.ResourceVersion != a.DeploymentRV || d.Metadata.Generation != a.Generation ||
			d.Status.ObservedGeneration != a.ObservedGeneration || d.Spec.Replicas == nil || *d.Spec.Replicas != a.Desired ||
			d.Status.ReadyReplicas != a.Ready || len(d.Spec.Selector.MatchLabels) == 0 || len(d.Spec.Selector.MatchExpressions) > 0 {
			return d, unknownf("Deployment changed since first round")
		}
		return d, nil
	}
	before, err := readDeployment()
	if err != nil {
		return result, err
	}
	selector := make([]string, 0, len(before.Spec.Selector.MatchLabels))
	for k, v := range before.Spec.Selector.MatchLabels {
		if !selectorLabelOK(k, v) {
			return result, unknownf("unsafe follow-up selector")
		}
		selector = append(selector, fmt.Sprintf("%s=%s", k, v))
	}
	sort.Strings(selector)
	listPath := "/api/v1/namespaces/" + a.Namespace + "/pods?labelSelector=" + url.QueryEscape(strings.Join(selector, ","))
	var pods readinessPodList
	if err := getJSON(ctx, hc, u, listPath, c.KubernetesBearerToken, &pods); err != nil {
		return result, err
	}
	if !boundedVersion(pods.Metadata.ResourceVersion) || pods.Metadata.Continue != "" || pods.Items == nil || len(pods.Items) != len(a.Pods) {
		return result, unknownf("incomplete or changed readiness Pod list")
	}
	projected := make([]PodReadiness, 0, len(pods.Items))
	for _, p := range pods.Items {
		if p.Metadata.Namespace != a.Namespace || !boundedVersion(p.Metadata.ResourceVersion) {
			return result, unknownf("readiness Pod scope or version mismatch")
		}
		for k, v := range before.Spec.Selector.MatchLabels {
			if actual, ok := p.Metadata.Labels[k]; !ok || actual != v {
				return result, unknownf("readiness Pod selector mismatch")
			}
		}
		ready := "Missing"
		for _, condition := range p.Status.Conditions {
			if condition.Type != "Ready" {
				continue
			}
			if ready != "Missing" {
				return result, unknownf("ambiguous Pod Ready condition")
			}
			switch condition.Status {
			case "True", "False", "Unknown":
				ready = condition.Status
			default:
				return result, unknownf("invalid Pod Ready condition")
			}
		}
		projected = append(projected, PodReadiness{PodIdentity: PodIdentity{UID: p.Metadata.UID, Name: p.Metadata.Name, Phase: p.Status.Phase},
			ResourceVersion: p.Metadata.ResourceVersion, ReadyCondition: ready})
	}
	sort.Slice(projected, func(i, j int) bool { return projected[i].UID < projected[j].UID })
	after, err := readDeployment()
	if err != nil {
		return result, err
	}
	if !reflect.DeepEqual(before, after) {
		return result, unknownf("Deployment changed during follow-up")
	}
	result = ReadinessFollowup{SchemaVersion: ReadinessFollowupSchema, Status: "OBSERVED", IncidentID: a.IncidentID,
		ParentBundleSHA256: a.BundleSHA256, ParentEvidenceID: a.EvidenceID, Namespace: a.Namespace, Deployment: a.Deployment,
		DeploymentUID: a.DeploymentUID, DeploymentRV: a.DeploymentRV, PodListRV: pods.Metadata.ResourceVersion,
		ObservedAt: clock().UTC().Format(time.RFC3339Nano), Pods: projected}
	if ctx.Err() != nil {
		return ReadinessFollowup{}, unknownf("follow-up deadline exceeded")
	}
	if err := VerifyReadinessFollowup(a, result); err != nil {
		return ReadinessFollowup{}, err
	}
	return result, nil
}
