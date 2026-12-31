package observe

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestReadinessFollowupBoundedAndIdentityPinned(t *testing.T) {
	now := time.Now().UTC()
	anchor := ReadinessAnchor{IncidentID: "alert-a", BundleSHA256: strings.Repeat("a", 64), EvidenceID: "obs-k",
		Namespace: "demo", Deployment: "checkout", DeploymentUID: "d-1", DeploymentRV: "10",
		Generation: 2, ObservedGeneration: 2, Desired: 1, Ready: 0, ObservedAt: now.Add(-time.Second),
		Pods: []PodIdentity{{UID: "p-1", Name: "checkout-0", Phase: "Running"}}}
	dep := `{"metadata":{"name":"checkout","namespace":"demo","uid":"d-1","resourceVersion":"10","generation":2},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"checkout"}}},"status":{"observedGeneration":2}}`
	pod := `{"metadata":{"resourceVersion":"12"},"items":[{"metadata":{"uid":"p-1","name":"checkout-0","namespace":"demo","resourceVersion":"11","labels":{"app":"checkout"}},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"False","message":"secret must not be exported"}]}}]}`
	for _, mode := range []string{"normal", "missing", "unknown", "true", "changed-deployment", "changed-pod", "label-mismatch", "duplicate-ready", "invalid-ready", "paginated", "forbidden", "expired-anchor", "healthy-anchor", "zero-anchor", "zero-list-version", "zero-pod-version"} {
		t.Run(mode, func(t *testing.T) {
			a := anchor
			if mode == "expired-anchor" {
				a.ObservedAt = now.Add(-3 * time.Minute)
			}
			if mode == "zero-anchor" {
				a.DeploymentRV = "0"
			}
			if mode == "healthy-anchor" {
				a.Ready = 1
			}
			var paths []string
			var mu sync.Mutex
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer reader" {
					t.Errorf("unexpected request %s", r.Method)
				}
				mu.Lock()
				paths = append(paths, r.URL.Path)
				count := len(paths)
				mu.Unlock()
				if strings.Contains(r.URL.Path, "/deployments/") {
					body := dep
					if mode == "zero-anchor" {
						body = strings.ReplaceAll(body, `"resourceVersion":"10"`, `"resourceVersion":"0"`)
					}
					if mode == "changed-deployment" && count == 3 {
						body = strings.ReplaceAll(body, `"resourceVersion":"10"`, `"resourceVersion":"99"`)
					}
					fmt.Fprint(w, body)
					return
				}
				if r.URL.Query().Get("labelSelector") != "app=checkout" {
					t.Errorf("unexpected selector")
				}
				body := pod
				switch mode {
				case "forbidden":
					w.WriteHeader(403)
					return
				case "missing":
					body = strings.Replace(body, `"type":"Ready"`, `"type":"Other"`, 1)
				case "unknown":
					body = strings.Replace(body, `"status":"False"`, `"status":"Unknown"`, 1)
				case "true":
					body = strings.Replace(body, `"status":"False"`, `"status":"True"`, 1)
				case "changed-pod":
					body = strings.Replace(body, `"uid":"p-1"`, `"uid":"p-2"`, 1)
				case "label-mismatch":
					body = strings.Replace(body, `"app":"checkout"`, `"app":"other"`, 1)
				case "duplicate-ready":
					body = strings.Replace(body, `"conditions":[`, `"conditions":[{"type":"Ready","status":"True"},`, 1)
				case "invalid-ready":
					body = strings.Replace(body, `"status":"False"`, `"status":"Maybe"`, 1)
				case "zero-list-version":
					body = strings.Replace(body, `"resourceVersion":"12"`, `"resourceVersion":"0"`, 1)
				case "zero-pod-version":
					body = strings.Replace(body, `"resourceVersion":"11"`, `"resourceVersion":"0"`, 1)
				case "paginated":
					body = strings.Replace(body, `"resourceVersion":"12"`, `"resourceVersion":"12","continue":"next"`, 1)
				}
				fmt.Fprint(w, body)
			}))
			defer srv.Close()
			result, err := CollectReadinessFollowup(context.Background(), Config{KubernetesURL: srv.URL, KubernetesBearerToken: "reader", Now: func() time.Time { return now }}, a)
			mu.Lock()
			observedPaths := append([]string(nil), paths...)
			mu.Unlock()
			switch mode {
			case "normal", "missing", "unknown", "true":
				if err != nil {
					t.Fatal(err)
				}
				if len(observedPaths) != 3 || !strings.Contains(observedPaths[0], "/deployments/") || !strings.Contains(observedPaths[1], "/pods") || observedPaths[0] != observedPaths[2] {
					t.Fatalf("unexpected reads: %v", observedPaths)
				}
				want := map[string]string{"normal": "False", "missing": "Missing", "unknown": "Unknown", "true": "True"}[mode]
				if result.Pods[0].ReadyCondition != want {
					t.Fatalf("wrong condition %+v", result)
				}
				if result.RootCauseVerified || result.ExecutionAuthorized || result.SourceAuthenticated || result.RecoveryVerified {
					t.Fatal("authority promoted")
				}
				raw, _ := json.Marshal(result)
				if strings.Contains(string(raw), "secret") {
					t.Fatal("raw condition message escaped")
				}
				if err := VerifyReadinessFollowup(a, result); err != nil {
					t.Fatal(err)
				}
				// A reported zero resourceVersion cannot establish a stable
				// read, even if other identities and the parent digest match.
				zeroList := result
				zeroList.PodListRV = "0"
				if VerifyReadinessFollowup(a, zeroList) == nil {
					t.Fatal("zero list resourceVersion accepted by verifier")
				}
				zeroPod := result
				zeroPod.Pods = append([]PodReadiness(nil), result.Pods...)
				zeroPod.Pods[0].ResourceVersion = "0"
				if VerifyReadinessFollowup(a, zeroPod) == nil {
					t.Fatal("zero pod resourceVersion accepted by verifier")
				}
				result.Pods[0].UID = "replacement"
				if VerifyReadinessFollowup(a, result) == nil {
					t.Fatal("replaced pod accepted")
				}
			default:
				if err == nil {
					t.Fatalf("expected rejection: %+v", result)
				}
				if (mode == "expired-anchor" || mode == "healthy-anchor" || mode == "zero-anchor") && len(observedPaths) != 0 {
					t.Fatal("invalid anchor reached source")
				}
			}
		})
	}
}
