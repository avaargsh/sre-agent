package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func deliveryArgs(alert, plan, dir, url string) []string {
	args := bridgeArgs(alert, plan, dir, url)
	for i, arg := range args {
		if arg == "--out" {
			args[i] = "--dedup-dir"
		}
	}
	return args
}

func deliveryServer(t *testing.T, hook func(*http.Request) bool) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		if r.Method != http.MethodGet || (hook != nil && !hook(r)) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/apis/apps/v1/namespaces/golden-demo/deployments/checkout-api":
			fmt.Fprint(w, `{"metadata":{"uid":"d1","name":"checkout-api","namespace":"golden-demo","resourceVersion":"1","generation":1},"spec":{"replicas":2,"selector":{"matchLabels":{"app":"checkout-api"}}},"status":{"readyReplicas":2,"observedGeneration":1}}`)
		case "/api/v1/namespaces/golden-demo/pods":
			fmt.Fprint(w, `{"metadata":{"resourceVersion":"2"},"items":[]}`)
		case "/api/v1/query":
			fmt.Fprintf(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[%d,"0.2"]}]}}`, time.Now().Unix())
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server, &reads
}

func deliveryRun(args []string) (int, []byte, string) {
	var stdout, stderr bytes.Buffer
	// Opt-in: the same behavioral tests exercise the freshly built binary
	// as separate OS processes, rather than the in-process command dispatcher.
	if binary := os.Getenv("SRE_ALERT_DELIVERY_CLI"); binary != "" {
		cmd := exec.Command(binary, args...)
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		if err == nil {
			return 0, stdout.Bytes(), stderr.String()
		}
		if exit, ok := err.(*exec.ExitError); ok {
			return exit.ExitCode(), stdout.Bytes(), stderr.String()
		}
		return -1, stdout.Bytes(), err.Error()
	}
	code := run(args, &stdout, &stderr)
	return code, stdout.Bytes(), stderr.String()
}

func deliveryReceipt(t *testing.T, args []string, want string) map[string]any {
	t.Helper()
	code, raw, err := deliveryRun(args)
	if code != 0 {
		t.Fatalf("delivery failed: %d %s", code, err)
	}
	var result map[string]any
	if e := json.Unmarshal(raw, &result); e != nil {
		t.Fatal(e)
	}
	if result["status"] != want || result["source_authenticated"] != false ||
		result["authorizes_execution"] != false || result["root_cause_verified"] != false ||
		result["recovery_verified"] != false || result["fresh_observation"] != (want == "COLLECTED") {
		t.Fatalf("wrong receipt: %v", result)
	}
	return result
}

func privateDeliveryDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestAlertDeliveryDedupExactReplayAndUpdatedAlert(t *testing.T) {
	alert, plan, _ := alertBridgeInputs(t)
	dir := privateDeliveryDir(t)
	server, reads := deliveryServer(t, nil)
	args := deliveryArgs(alert, plan, dir, server.URL)
	first := deliveryReceipt(t, args, "COLLECTED")
	second := deliveryReceipt(t, args, "REUSED")
	if reads.Load() != 3 || first["delivery_key"] != second["delivery_key"] ||
		first["bundle_sha256"] != second["bundle_sha256"] || first["bundle_path"] != second["bundle_path"] ||
		first["incident_id"] != second["incident_id"] {
		t.Fatalf("replay repeated reads or changed identity: %d %v %v", reads.Load(), first, second)
	}
	path := first["bundle_path"].(string)
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("invalid evidence file: %v %v", info, err)
	}
	// Exact bytes changed, yet group correlation is unchanged. An old plan is
	// not an acceptable cache hit; the updated alert requires a fresh plan.
	if err := os.WriteFile(alert, []byte(strings.Replace(testAlert, "above SLO", "above warning SLO", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := deliveryRun(args); code != 3 || len(out) != 0 || reads.Load() != 3 {
		t.Fatalf("stale plan admitted: %d %d", code, reads.Load())
	}
	nextPlan := filepath.Join(filepath.Dir(plan), "next.json")
	if code, _, stderr := deliveryRun([]string{"plan-alert", "--file", alert, "--cluster", "lab-a", "--namespace", "golden-demo", "--deployment", "checkout-api", "--out", nextPlan}); code != 0 {
		t.Fatalf("new plan: %s", stderr)
	}
	next := deliveryReceipt(t, deliveryArgs(alert, nextPlan, dir, server.URL), "COLLECTED")
	if next["incident_id"] != first["incident_id"] || next["delivery_key"] == first["delivery_key"] || reads.Load() != 6 {
		t.Fatalf("updated delivery incorrectly coalesced: %d %v", reads.Load(), next)
	}
}

func TestAlertDeliveryDedupConcurrentWorkers(t *testing.T) {
	alert, plan, _ := alertBridgeInputs(t)
	dir := privateDeliveryDir(t)
	started, unblock := make(chan struct{}), make(chan struct{})
	var once, finish sync.Once
	defer finish.Do(func() { close(unblock) })
	server, reads := deliveryServer(t, func(r *http.Request) bool {
		if strings.Contains(r.URL.Path, "/deployments/") {
			once.Do(func() { close(started) })
			<-unblock
		}
		return true
	})
	args := deliveryArgs(alert, plan, dir, server.URL)
	type result struct {
		code int
		out  []byte
		err  string
	}
	done := make(chan result, 1)
	go func() {
		code, out, err := deliveryRun(args)
		done <- result{code, out, err}
	}()
	select {
	case <-started:
	case r := <-done:
		t.Fatalf("first worker did not reach source: %+v", r)
	case <-time.After(5 * time.Second):
		t.Fatal("first worker never reached source")
	}
	// First request is in flight. A second process must not start a read.
	if code, out, err := deliveryRun(args); code != 3 || len(out) != 0 || !strings.Contains(err, "claim") || reads.Load() != 1 {
		t.Fatalf("concurrent worker not excluded: %d %s %d", code, err, reads.Load())
	}
	finish.Do(func() { close(unblock) })
	select {
	case r := <-done:
		if r.code != 0 {
			t.Fatalf("first worker failed: %+v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("first worker did not finish")
	}
	deliveryReceipt(t, args, "REUSED")
	if reads.Load() != 3 {
		t.Fatalf("duplicated source reads: %d", reads.Load())
	}
}

func TestAlertDeliveryDedupRetryOnOrdinaryFailure(t *testing.T) {
	alert, plan, _ := alertBridgeInputs(t)
	dir := privateDeliveryDir(t)
	var healthy atomic.Bool
	server, reads := deliveryServer(t, func(*http.Request) bool { return healthy.Load() })
	args := deliveryArgs(alert, plan, dir, server.URL)
	if code, out, _ := deliveryRun(args); code == 0 || len(out) != 0 {
		t.Fatal("failed source published success")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("ordinary failure leaked claims: %v %v", entries, err)
	}
	before := reads.Load()
	healthy.Store(true)
	deliveryReceipt(t, args, "COLLECTED")
	if reads.Load() != before+3 {
		t.Fatal("failed attempt could not be safely retried")
	}
}

func TestAlertDeliveryDedupCorruptOrInterruptedPublication(t *testing.T) {
	for _, fault := range []string{"wrong-binding", "wrong-bundle", "missing-binding", "missing-bundle", "interrupted-claim", "symlink-bundle"} {
		t.Run(fault, func(t *testing.T) {
			alert, plan, _ := alertBridgeInputs(t)
			dir := privateDeliveryDir(t)
			server, reads := deliveryServer(t, nil)
			args := deliveryArgs(alert, plan, dir, server.URL)
			first := deliveryReceipt(t, args, "COLLECTED")
			path := first["bundle_path"].(string)
			prefix := strings.TrimSuffix(path, ".json")
			binding := prefix + ".binding.json"
			switch fault {
			case "wrong-binding":
				raw, err := os.ReadFile(binding)
				if err != nil {
					t.Fatal(err)
				}
				changed := bytes.Replace(raw, []byte(first["raw_alert_sha256"].(string)), []byte(strings.Repeat("0", 64)), 1)
				if err := os.WriteFile(binding, changed, 0600); err != nil {
					t.Fatal(err)
				}
			case "wrong-bundle":
				if err := os.WriteFile(path, []byte("{}\n"), 0600); err != nil {
					t.Fatal(err)
				}
			case "missing-binding":
				if err := os.Remove(binding); err != nil {
					t.Fatal(err)
				}
			case "missing-bundle":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "interrupted-claim":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(binding); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(prefix+".claim", 0700); err != nil {
					t.Fatal(err)
				}
			case "symlink-bundle":
				renamed := filepath.Join(dir, "other.json")
				if err := os.Rename(path, renamed); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(renamed, path); err != nil {
					t.Fatal(err)
				}
			}
			code, out, err := deliveryRun(args)
			if code != 3 || len(out) != 0 || !strings.Contains(err, "UNKNOWN:") || reads.Load() != 3 {
				t.Fatalf("corrupt/interrupted publication caused new reads or false success: %d %s %d", code, err, reads.Load())
			}
		})
	}
}

func TestAlertDeliveryDedupSeparateProfilesAndPrivateDirectory(t *testing.T) {
	alert, plan, _ := alertBridgeInputs(t)
	dir := privateDeliveryDir(t)
	server, reads := deliveryServer(t, nil)
	args := deliveryArgs(alert, plan, dir, server.URL)
	first := deliveryReceipt(t, args, "COLLECTED")
	next := deliveryReceipt(t, append(append([]string(nil), args...), "--query", "max(other_latency)"), "COLLECTED")
	if next["delivery_key"] == first["delivery_key"] || reads.Load() != 6 {
		t.Fatal("different operator query incorrectly deduplicated")
	}
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := deliveryRun(args); code != 3 || len(out) != 0 || reads.Load() != 6 {
		t.Fatal("public artifact directory admitted")
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(dir, alias); err != nil {
		t.Fatal(err)
	}
	if code, out, _ := deliveryRun(deliveryArgs(alert, plan, alias, server.URL)); code != 3 || len(out) != 0 || reads.Load() != 6 {
		t.Fatal("symlink artifact directory admitted")
	}
	if code, out, _ := deliveryRun(append(append([]string(nil), args...), "--out", filepath.Join(dir, "legacy"))); code != 2 || len(out) != 0 || reads.Load() != 6 {
		t.Fatal("ambiguous output modes admitted")
	}
}

// This acceptance case requires the actual built CLI. SIGKILL is sent only
// to the test-owned child after its first loopback source request is observed.
func TestAlertDeliveryDedupKilledProcess(t *testing.T) {
	binary := os.Getenv("SRE_ALERT_DELIVERY_CLI")
	if binary == "" {
		t.Skip("requires exact built CLI subprocess")
	}
	alert, plan, _ := alertBridgeInputs(t)
	dir := privateDeliveryDir(t)
	started, unblock := make(chan struct{}), make(chan struct{})
	var once sync.Once
	defer close(unblock)
	server, reads := deliveryServer(t, func(r *http.Request) bool {
		once.Do(func() { close(started) })
		<-unblock
		return true
	})
	args := deliveryArgs(alert, plan, dir, server.URL)
	cmd := exec.Command(binary, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("child never reached source")
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err == nil {
		t.Fatal("killed worker returned success")
	}
	if stdout.Len() != 0 {
		t.Fatal("interrupted worker published receipt")
	}
	if code, out, err := deliveryRun(args); code != 3 || len(out) != 0 || !strings.Contains(err, "claim") || reads.Load() != 1 {
		t.Fatalf("worker death repeated reads or returned success: %d %s %d", code, err, reads.Load())
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	hasClaim := false
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".claim") {
			hasClaim = true
		}
		if strings.HasSuffix(entry.Name(), ".json") {
			t.Fatal("killed worker published final artifact")
		}
	}
	if !hasClaim {
		t.Fatal("interrupted claim disappeared")
	}
}
