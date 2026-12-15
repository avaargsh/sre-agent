package observe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/sre-agent/internal/workloadtopology"
)

func TestOwnershipFollowupPinnedDiscovery(t *testing.T) {
	now := time.Now().UTC()
	a := ReadinessAnchor{IncidentID: "alert-a", BundleSHA256: strings.Repeat("a", 64), EvidenceID: "obs-k", Namespace: "demo", Deployment: "checkout", DeploymentUID: "d-1", DeploymentRV: "10", Generation: 2, ObservedGeneration: 2, Desired: 1, Ready: 0, ObservedAt: now.Add(-time.Second), Pods: []PodIdentity{{UID: "p-1", Name: "checkout-0", Phase: "Running"}}}
	r := ReadinessFollowup{SchemaVersion: ReadinessFollowupSchema, Status: "OBSERVED", IncidentID: a.IncidentID, ParentBundleSHA256: a.BundleSHA256, ParentEvidenceID: a.EvidenceID, Namespace: a.Namespace, Deployment: a.Deployment, DeploymentUID: a.DeploymentUID, DeploymentRV: a.DeploymentRV, PodListRV: "13", ObservedAt: now.Format(time.RFC3339Nano), Pods: []PodReadiness{{PodIdentity: a.Pods[0], ResourceVersion: "12", ReadyCondition: "False"}}}
	d := `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"name":"checkout","namespace":"demo","uid":"d-1","resourceVersion":"10"},"spec":{"private":"unexported"}}`
	rs := `{"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"name":"checkout-rs","namespace":"demo","uid":"rs-1","resourceVersion":"11","ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"checkout","uid":"d-1","controller":true}]}}`
	p := `{"apiVersion":"v1","kind":"Pod","metadata":{"name":"checkout-0","namespace":"demo","uid":"p-1","resourceVersion":"12","ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"checkout-rs","uid":"rs-1","controller":true}]},"spec":{"secret":"do-not-export"}}`
	order := []string{"pods/checkout-0", "deployments/checkout", "replicasets/checkout-rs", "pods/checkout-0", "pods/checkout-0", "replicasets/checkout-rs", "deployments/checkout"}
	for _, mode := range []string{"stable", "no-owner", "wrong-owner-kind", "unsafe-name", "wrong-owner-uid", "wrong-pod-rv", "changed-discovery", "changed-deployment", "changed-replicaset", "denied", "expired", "tampered-parent"} {
		t.Run(mode, func(t *testing.T) {
			parent := r
			anchor := a
			if mode == "expired" {
				anchor.ObservedAt = now.Add(-3 * time.Minute)
			}
			if mode == "tampered-parent" {
				parent.ParentBundleSHA256 = strings.Repeat("b", 64)
			}
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
				i := int(calls.Add(1)) - 1
				if i >= len(order) || req.Method != "GET" || !strings.HasSuffix(req.URL.Path, "/"+order[i]) || req.URL.RawQuery != "" || req.Header.Get("Authorization") != "Bearer reader" {
					t.Errorf("unexpected read %d %s %s", i, req.Method, req.URL)
					w.WriteHeader(400)
					return
				}
				raw := p
				switch {
				case strings.Contains(req.URL.Path, "/deployments/"):
					raw = d
					if mode == "changed-deployment" {
						raw = strings.Replace(raw, `"resourceVersion":"10"`, `"resourceVersion":"99"`, 1)
					}
				case strings.Contains(req.URL.Path, "/replicasets/"):
					raw = rs
					if mode == "denied" {
						w.WriteHeader(403)
						return
					}
					if mode == "changed-replicaset" && i == 5 {
						raw = strings.Replace(raw, `"resourceVersion":"11"`, `"resourceVersion":"98"`, 1)
					}
				default:
					switch mode {
					case "no-owner":
						raw = strings.Replace(raw, `"controller":true`, `"controller":false`, 1)
					case "wrong-owner-kind":
						raw = strings.Replace(raw, `"kind":"ReplicaSet"`, `"kind":"Job"`, 1)
					case "unsafe-name":
						raw = strings.Replace(raw, "checkout-rs", "../secrets", 1)
					case "wrong-owner-uid":
						raw = strings.Replace(raw, "rs-1", "replacement", 1)
					case "wrong-pod-rv":
						raw = strings.Replace(raw, `"resourceVersion":"12"`, `"resourceVersion":"97"`, 1)
					case "changed-discovery":
						if i > 0 {
							raw = strings.Replace(raw, "do-not-export", "changed", 1)
						}
					}
				}
				fmt.Fprint(w, raw)
			}))
			defer srv.Close()
			o, err := CollectOwnershipFollowup(context.Background(), Config{KubernetesURL: srv.URL, KubernetesBearerToken: "reader", Now: func() time.Time { return now }}, anchor, parent)
			if mode != "stable" {
				if err == nil || len(o.Chains) != 0 {
					t.Fatalf("bad chain admitted: %+v", o)
				}
				limits := map[string]int32{"expired": 0, "tampered-parent": 0, "no-owner": 1, "wrong-owner-kind": 1, "unsafe-name": 1, "wrong-pod-rv": 1, "denied": 3}
				if want, ok := limits[mode]; ok && calls.Load() != want {
					t.Fatalf("reads=%d want=%d", calls.Load(), want)
				}
				return
			}
			if err != nil || calls.Load() != 7 || VerifyOwnershipFollowup(anchor, parent, o) != nil {
				t.Fatalf("stable chain failed: %+v %v", o, err)
			}
			b, _ := json.Marshal(o)
			if strings.Contains(string(b), "do-not-export") || strings.Contains(string(b), "unexported") {
				t.Fatal("raw configuration escaped")
			}
			o.Chains[0].PodController.UID = "other"
			if VerifyOwnershipFollowup(anchor, parent, o) == nil {
				t.Fatal("relinked chain accepted")
			}
		})
	}
}

func TestOwnershipProjectionAllPodsAndSharedReplicaSet(t *testing.T) {
	now := time.Now().UTC()
	a := ReadinessAnchor{IncidentID: "alert-a", BundleSHA256: strings.Repeat("a", 64), EvidenceID: "obs-k", Namespace: "demo", Deployment: "checkout", DeploymentUID: "d-1", DeploymentRV: "10", Generation: 2, ObservedGeneration: 2, Desired: 2, Ready: 0, ObservedAt: now.Add(-time.Second), Pods: []PodIdentity{{UID: "p-1", Name: "checkout-0", Phase: "Running"}, {UID: "p-2", Name: "checkout-1", Phase: "Running"}}}
	r := ReadinessFollowup{SchemaVersion: ReadinessFollowupSchema, Status: "OBSERVED", IncidentID: a.IncidentID, ParentBundleSHA256: a.BundleSHA256, ParentEvidenceID: a.EvidenceID, Namespace: a.Namespace, Deployment: a.Deployment, DeploymentUID: a.DeploymentUID, DeploymentRV: a.DeploymentRV, PodListRV: "13", ObservedAt: now.Format(time.RFC3339Nano)}
	source := func(kind, name, uid, rv string) workloadtopology.Source {
		return workloadtopology.Source{Kind: kind, Namespace: a.Namespace, Name: name, UID: uid, ResourceVersion: rv, SHA256: strings.Repeat("a", 64)}
	}
	o := OwnershipFollowup{SchemaVersion: OwnershipFollowupSchema, Status: "LINKED", IncidentID: a.IncidentID, ParentBundleSHA256: a.BundleSHA256, ObservedAt: r.ObservedAt}
	for _, p := range a.Pods {
		r.Pods = append(r.Pods, PodReadiness{PodIdentity: p, ResourceVersion: "12", ReadyCondition: "False"})
		o.Chains = append(o.Chains, workloadtopology.ChainProjection{Deployment: source("Deployment", "checkout", "d-1", "10"), ReplicaSet: source("ReplicaSet", "checkout-rs", "rs-1", "11"), Pod: source("Pod", p.Name, p.UID, "12"), ReplicaSetController: workloadtopology.ControllerReference{APIVersion: "apps/v1", Kind: "Deployment", Name: "checkout", UID: "d-1"}, PodController: workloadtopology.ControllerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "checkout-rs", UID: "rs-1"}})
	}
	o.ReadinessSHA256 = readinessDigest(r)
	if VerifyOwnershipFollowup(a, r, o) != nil {
		t.Fatal("valid complete chains rejected")
	}
	for _, mutate := range []func(*OwnershipFollowup){
		func(v *OwnershipFollowup) { v.Chains = v.Chains[:1] },
		func(v *OwnershipFollowup) { v.Chains[1].ReplicaSet.ResourceVersion = "99" },
		func(v *OwnershipFollowup) {
			v.Chains[1].ReplicaSet.UID = "replacement"
			v.Chains[1].PodController.UID = "replacement"
		},
		func(v *OwnershipFollowup) { v.Chains[0].Pod.ResourceVersion = "99" },
		func(v *OwnershipFollowup) { v.Chains[1].Deployment.SHA256 = strings.Repeat("b", 64) },
		func(v *OwnershipFollowup) { v.RootCauseVerified = true },
		func(v *OwnershipFollowup) { v.ReadinessSHA256 = strings.Repeat("b", 64) },
	} {
		bad := o
		bad.Chains = append([]workloadtopology.ChainProjection(nil), o.Chains...)
		mutate(&bad)
		if VerifyOwnershipFollowup(a, r, bad) == nil {
			t.Fatalf("invalid projection accepted %+v", bad)
		}
	}
	for i := 2; i < 9; i++ {
		p := PodIdentity{UID: fmt.Sprintf("p-%d", i+1), Name: fmt.Sprintf("checkout-%d", i), Phase: "Running"}
		a.Pods = append(a.Pods, p)
		r.Pods = append(r.Pods, PodReadiness{PodIdentity: p, ResourceVersion: "12", ReadyCondition: "False"})
	}
	a.Desired = 9
	if VerifyReadinessFollowup(a, r) != nil {
		t.Fatal("test fixture should be a valid readiness parent")
	}
	if validOwnershipParent(a, r) {
		t.Fatal("nine Pods exceed ownership budget")
	}
}
