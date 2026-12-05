package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/sre-agent/internal/observe"
)

func TestReadinessFollowupCLIRechecksFrozenParentAndBindsReport(t *testing.T) {
	alert, plan, bundle := alertBridgeInputs(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" {
			t.Errorf("unexpected method %s", r.Method)
		}
		switch {
		case strings.Contains(r.URL.Path, "/deployments/"):
			fmt.Fprint(w, `{"metadata":{"uid":"d1","name":"checkout-api","namespace":"golden-demo","resourceVersion":"7","generation":1},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"checkout-api"}}},"status":{"observedGeneration":1}}`)
		case strings.Contains(r.URL.Path, "/pods"):
			fmt.Fprint(w, `{"metadata":{"resourceVersion":"8"},"items":[{"metadata":{"uid":"p-1","name":"checkout-api-0","namespace":"golden-demo","resourceVersion":"8","labels":{"app":"checkout-api"}},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"False"}]}}]}`)
		case r.URL.Path == "/api/v1/query":
			fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[%d,"0.2"]}]}}`, time.Now().Unix())
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	var out, errout bytes.Buffer
	if code := run(bridgeArgs(alert, plan, bundle, srv.URL), &out, &errout); code != 0 {
		t.Fatalf("first round failed: %s", errout.String())
	}
	args := reviewArgs(alert, plan, bundle)[1:]
	live := append([]string{"followup-alert-readiness"}, args...)
	live = append(live, "--kube-api", srv.URL)
	out.Reset()
	errout.Reset()
	if code := run(live, &out, &errout); code != 0 {
		t.Fatalf("follow-up failed: %s", errout.String())
	}
	if calls.Load() != 6 {
		t.Fatalf("expected 3+3 reads, got %d", calls.Load())
	}
	frozen := append([]byte(nil), out.Bytes()...)
	report := filepath.Join(t.TempDir(), "followup.json")
	if err := os.WriteFile(report, frozen, 0600); err != nil {
		t.Fatal(err)
	}
	offline := append([]string{"verify-alert-readiness-followup"}, args...)
	offline = append(offline, "--followup", report)
	out.Reset()
	errout.Reset()
	if code := run(offline, &out, &errout); code != 0 || !bytes.Equal(out.Bytes(), frozen) {
		t.Fatalf("offline failed: %s", errout.String())
	}
	var r observe.ReadinessFollowup
	if err := json.Unmarshal(frozen, &r); err != nil {
		t.Fatal(err)
	}
	r.Pods[0].UID = "replacement"
	bad, _ := json.Marshal(r)
	if err := os.WriteFile(report, append(bad, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run(offline, &out, &errout); code != 3 || out.Len() != 0 {
		t.Fatal("repinned identity accepted")
	}
	if err := os.WriteFile(bundle, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if code := run(live, &out, &errout); code != 3 || out.Len() != 0 || calls.Load() != 6 {
		t.Fatal("unreviewed first round reached API")
	}
}

func TestOwnershipFollowupCLI(t *testing.T) {
	alert, plan, bundle := alertBridgeInputs(t)
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.Method != "GET" {
			t.Errorf("not read-only: %s", r.Method)
		}
		switch {
		case strings.Contains(r.URL.Path, "/deployments/"):
			fmt.Fprint(w, `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"uid":"d1","name":"checkout-api","namespace":"golden-demo","resourceVersion":"7","generation":1},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"checkout-api"}}},"status":{"observedGeneration":1}}`)
		case strings.Contains(r.URL.Path, "/replicasets/"):
			fmt.Fprint(w, `{"apiVersion":"apps/v1","kind":"ReplicaSet","metadata":{"uid":"r1","name":"checkout-rs","namespace":"golden-demo","resourceVersion":"6","ownerReferences":[{"apiVersion":"apps/v1","kind":"Deployment","name":"checkout-api","uid":"d1","controller":true}]}}`)
		case strings.HasSuffix(r.URL.Path, "/pods/checkout-api-0"):
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"Pod","metadata":{"uid":"p-1","name":"checkout-api-0","namespace":"golden-demo","resourceVersion":"8","labels":{"app":"checkout-api"},"ownerReferences":[{"apiVersion":"apps/v1","kind":"ReplicaSet","name":"checkout-rs","uid":"r1","controller":true}]},"status":{"phase":"Running","podIP":"10.0.0.2","podIPs":[{"ip":"10.0.0.2"}],"conditions":[{"type":"Ready","status":"False"}]}}`)
		case strings.HasSuffix(r.URL.Path, "/services/checkout"):
			fmt.Fprint(w, `{"apiVersion":"v1","kind":"Service","metadata":{"uid":"svc1","name":"checkout","namespace":"golden-demo","resourceVersion":"11"},"spec":{"type":"ClusterIP","clusterIP":"10.1.0.2","ipFamilies":["IPv4"],"selector":{"app":"checkout-api"},"ports":[{"name":"http","port":80,"targetPort":8080,"protocol":"TCP"}]}}`)
		case strings.HasSuffix(r.URL.Path, "/endpointslices"):
			if r.URL.Query().Get("labelSelector") != "kubernetes.io/service-name=checkout" || r.URL.Query().Get("limit") != "129" {
				t.Error("unexpected slice list query")
			}
			fmt.Fprint(w, `{"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSliceList","metadata":{"resourceVersion":"15"},"items":[{"metadata":{"name":"checkout-slice","uid":"slice1","namespace":"golden-demo","resourceVersion":"14","labels":{"kubernetes.io/service-name":"checkout"},"ownerReferences":[{"apiVersion":"v1","kind":"Service","name":"checkout","uid":"svc1","controller":true}]},"addressType":"IPv4","ports":[{"name":"http","protocol":"TCP","port":8080}],"endpoints":[{"addresses":["10.0.0.2"],"conditions":{"ready":false},"targetRef":{"apiVersion":"v1","kind":"Pod","namespace":"golden-demo","name":"checkout-api-0","uid":"p-1"}}]}]}`)
		case strings.HasSuffix(r.URL.Path, "/pods"):
			fmt.Fprint(w, `{"metadata":{"resourceVersion":"8"},"items":[{"metadata":{"uid":"p-1","name":"checkout-api-0","namespace":"golden-demo","resourceVersion":"8","labels":{"app":"checkout-api"}},"status":{"phase":"Running","conditions":[{"type":"Ready","status":"False"}]}}]}`)
		case r.URL.Path == "/api/v1/query":
			fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[%d,"0.2"]}]}}`, time.Now().Unix())
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	var out, errs bytes.Buffer
	if run(bridgeArgs(alert, plan, bundle, srv.URL), &out, &errs) != 0 {
		t.Fatal(errs.String())
	}
	scope := reviewArgs(alert, plan, bundle)[1:]
	out.Reset()
	if run(append(append([]string{"followup-alert-readiness"}, scope...), "--kube-api", srv.URL), &out, &errs) != 0 {
		t.Fatal(errs.String())
	}
	parent := filepath.Join(t.TempDir(), "readiness.json")
	if err := os.WriteFile(parent, out.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	parentBytes := append([]byte(nil), out.Bytes()...)
	args := append(append([]string{}, scope...), "--followup", parent)
	live := append(append([]string{"followup-alert-ownership"}, args...), "--kube-api", srv.URL)
	out.Reset()
	if run(live, &out, &errs) != 0 {
		t.Fatal(errs.String())
	}
	if calls.Load() != 13 {
		t.Fatalf("reads=%d", calls.Load())
	}
	proof := filepath.Join(t.TempDir(), "ownership.json")
	good := append([]byte(nil), out.Bytes()...)
	if err := os.WriteFile(proof, good, 0600); err != nil {
		t.Fatal(err)
	}
	offline := append(append([]string{"verify-alert-ownership-followup"}, args...), "--ownership", proof)
	out.Reset()
	if run(offline, &out, &errs) != 0 || !bytes.Equal(out.Bytes(), good) {
		t.Fatal(errs.String())
	}
	serviceArgs := append(append([]string{}, args...), "--ownership", proof, "--service", "checkout", "--service-uid", "svc1", "--expected-target-port", "8080", "--expected-selector", "app=checkout-api")
	serviceLive := append(append([]string{"followup-alert-service"}, serviceArgs...), "--kube-api", srv.URL)
	out.Reset()
	if run(serviceLive, &out, &errs) != 0 {
		t.Fatal(errs.String())
	}
	if calls.Load() != 19 {
		t.Fatalf("reads=%d", calls.Load())
	}
	serviceProof := filepath.Join(t.TempDir(), "service-topology.json")
	serviceGood := append([]byte(nil), out.Bytes()...)
	var svc observe.ServiceTopologyFollowup
	if json.Unmarshal(serviceGood, &svc) != nil || svc.Status != "LINKED" || len(svc.Links) != 1 || svc.ReadyEndpoints != 0 {
		t.Fatal("unexpected topology")
	}
	if err := os.WriteFile(serviceProof, serviceGood, 0600); err != nil {
		t.Fatal(err)
	}
	serviceOffline := append(append([]string{"verify-alert-service-topology"}, serviceArgs...), "--service-topology", serviceProof)
	out.Reset()
	if run(serviceOffline, &out, &errs) != 0 || !bytes.Equal(out.Bytes(), serviceGood) {
		t.Fatal(errs.String())
	}
	svc.Links[0].Ready = true
	invalid, _ := json.Marshal(svc)
	if err := os.WriteFile(serviceProof, append(invalid, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if run(serviceOffline, &out, &errs) != 3 || out.Len() != 0 {
		t.Fatal("contradictory ready accepted")
	}
	var result observe.OwnershipFollowup
	if json.Unmarshal(good, &result) != nil {
		t.Fatal("decode")
	}
	result.Chains[0].ReplicaSetController.UID = "replaced"
	bad, _ := json.Marshal(result)
	if err := os.WriteFile(proof, append(bad, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if run(offline, &out, &errs) != 3 || out.Len() != 0 {
		t.Fatal("bad edge accepted")
	}
	if err := os.WriteFile(parent, append(parentBytes, ' '), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if run(live, &out, &errs) != 3 || out.Len() != 0 || calls.Load() != 19 {
		t.Fatal("noncanonical parent reached API")
	}
}
