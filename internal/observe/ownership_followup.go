package observe

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/avaargsh/sre-agent/internal/workloadtopology"
)

const OwnershipFollowupSchema = "sre.alert-ownership-followup/v1"
const maxOwnershipPods = 8

type OwnershipFollowup struct {
	SchemaVersion       string                             `json:"schema_version"`
	Status              string                             `json:"status"`
	IncidentID          string                             `json:"incident_id"`
	ParentBundleSHA256  string                             `json:"parent_bundle_sha256"`
	ReadinessSHA256     string                             `json:"readiness_sha256"`
	ObservedAt          string                             `json:"observed_at"`
	Chains              []workloadtopology.ChainProjection `json:"chains"`
	SourceAuthenticated bool                               `json:"source_authenticated"`
	RootCauseVerified   bool                               `json:"root_cause_verified"`
	RecoveryVerified    bool                               `json:"recovery_verified"`
	ExecutionAuthorized bool                               `json:"execution_authorized"`
}

func readinessDigest(r ReadinessFollowup) string {
	raw, _ := json.Marshal(r)
	sum := sha256.Sum256(append(raw, '\n'))
	return hex.EncodeToString(sum[:])
}

func validOwnershipParent(a ReadinessAnchor, r ReadinessFollowup) bool {
	return len(r.Pods) > 0 && len(r.Pods) <= maxOwnershipPods && VerifyReadinessFollowup(a, r) == nil
}

func chainTarget(a ReadinessAnchor, p PodReadiness) workloadtopology.Target {
	return workloadtopology.Target{Namespace: a.Namespace, DeploymentName: a.Deployment, DeploymentUID: a.DeploymentUID, PodName: p.Name, PodUID: p.UID}
}

// VerifyOwnershipFollowup replays only the binding and redacted ownership
// edges; the original API bytes are not exported or independently attested.
func VerifyOwnershipFollowup(a ReadinessAnchor, r ReadinessFollowup, o OwnershipFollowup) error {
	if !validOwnershipParent(a, r) || o.SchemaVersion != OwnershipFollowupSchema || o.Status != "LINKED" ||
		o.IncidentID != a.IncidentID || o.ParentBundleSHA256 != a.BundleSHA256 || o.ReadinessSHA256 != readinessDigest(r) ||
		o.SourceAuthenticated || o.RootCauseVerified || o.RecoveryVerified || o.ExecutionAuthorized ||
		len(o.Chains) != len(r.Pods) {
		return unknownf("invalid ownership follow-up binding")
	}
	stamp, e := time.Parse(time.RFC3339Nano, o.ObservedAt)
	parent, _ := time.Parse(time.RFC3339Nano, r.ObservedAt)
	if e != nil || stamp.UTC().Format(time.RFC3339Nano) != o.ObservedAt || stamp.Before(parent) || stamp.Sub(a.ObservedAt) > maxFollowupAge {
		return unknownf("ownership follow-up outside evidence window")
	}
	byRS := map[string]workloadtopology.Source{}
	byName := map[string]string{}
	podUIDs := map[string]bool{}
	for _, p := range r.Pods {
		podUIDs[p.UID] = true
	}
	for i, c := range o.Chains {
		p := r.Pods[i]
		if workloadtopology.VerifyProjection(chainTarget(a, p), c) != nil || c.Deployment.ResourceVersion != a.DeploymentRV ||
			c.Pod.ResourceVersion != p.ResourceVersion || c.Deployment != o.Chains[0].Deployment || podUIDs[c.ReplicaSet.UID] {
			return unknownf("mismatched or unstable ownership source")
		}
		if old, ok := byRS[c.ReplicaSet.UID]; ok && old != c.ReplicaSet {
			return unknownf("ReplicaSet changed across chains")
		}
		if uid, ok := byName[c.ReplicaSet.Name]; ok && uid != c.ReplicaSet.UID {
			return unknownf("ReplicaSet replaced across chains")
		}
		byRS[c.ReplicaSet.UID] = c.ReplicaSet
		byName[c.ReplicaSet.Name] = c.ReplicaSet.UID
	}
	return nil
}

// CollectOwnershipFollowup permits only 8 exact Pod/ReplicaSet chains, under
// one deadline and the original evidence window. All resource GETs are
// scoped; no selector/owner from candidate text grants permission.
func CollectOwnershipFollowup(ctx context.Context, c Config, a ReadinessAnchor, r ReadinessFollowup) (OwnershipFollowup, error) {
	var zero OwnershipFollowup
	if !validOwnershipParent(a, r) {
		return zero, unknownf("ineligible ownership parent")
	}
	clock := time.Now
	if c.Now != nil {
		clock = c.Now
	}
	parent, _ := time.Parse(time.RFC3339Nano, r.ObservedAt)
	now := clock().UTC()
	if now.Before(parent) || now.Sub(a.ObservedAt) > maxFollowupAge {
		return zero, unknownf("ownership parent expired")
	}
	ctx, cancel := context.WithTimeout(ctx, maxCollectionDuration)
	defer cancel()
	out := OwnershipFollowup{SchemaVersion: OwnershipFollowupSchema, Status: "LINKED", IncidentID: a.IncidentID, ParentBundleSHA256: a.BundleSHA256, ReadinessSHA256: readinessDigest(r)}
	for _, p := range r.Pods {
		target := chainTarget(a, p)
		obs, e := workloadtopology.CollectDiscovered(ctx, workloadtopology.CollectConfig{APIURL: c.KubernetesURL, Target: target, BearerToken: c.KubernetesBearerToken, Client: c.Client}, a.DeploymentRV, p.ResourceVersion)
		if e != nil {
			return zero, unknownf("ownership source unavailable or changed")
		}
		projection, e := workloadtopology.Project(target, obs)
		if e != nil {
			return zero, unknownf("ownership chain rejected")
		}
		out.Chains = append(out.Chains, projection)
	}
	out.ObservedAt = clock().UTC().Format(time.RFC3339Nano)
	if ctx.Err() != nil || VerifyOwnershipFollowup(a, r, out) != nil {
		return zero, unknownf("ownership follow-up changed or expired")
	}
	return out, nil
}
