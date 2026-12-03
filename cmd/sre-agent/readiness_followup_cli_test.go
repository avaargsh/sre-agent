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
