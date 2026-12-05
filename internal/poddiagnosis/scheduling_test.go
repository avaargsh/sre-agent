package poddiagnosis

import (
	"encoding/json"
	"strings"
	"testing"
)

const pendingPod = `{"apiVersion":"v1","kind":"Pod","metadata":{"namespace":"demo","name":"checkout-1","uid":"pod-uid-1","resourceVersion":"42"},"spec":{"containers":[{"name":"app"}]},"status":{"phase":"Pending","conditions":[{"type":"PodScheduled","status":"False","reason":"Unschedulable","message":"0/1 nodes are available: 1 Insufficient cpu."}]}}`

func TestPendingSchedulingSignalAndReplay(t *testing.T) {
	target, _ := fixture()
	report, err := AssessNative(target, []byte(pendingPod))
	if err != nil || report.Assessment.Status != "SIGNALS_PRESENT" || len(report.Assessment.Findings) != 1 ||
		report.Assessment.Findings[0] != (Finding{Code: "PodUnschedulable", TemporalScope: "current"}) ||
		report.Assessment.RootCauseVerified || report.Assessment.RecoveryVerified || report.SourceAuthenticated {
		t.Fatalf("unexpected scheduling report: %+v %v", report, err)
	}
	claim, err := json.Marshal(report)
	if err != nil || VerifyNativeReportJSON(target, []byte(pendingPod), report.RawSHA256, claim) != nil {
		t.Fatal("replay failed")
	}
	forged := strings.Replace(string(claim), "PodUnschedulable", "InsufficientCPU", 1)
	if VerifyNativeReportJSON(target, []byte(pendingPod), report.RawSHA256, []byte(forged)) == nil {
		t.Fatal("promoted CPU causal claim")
	}
	scheduled := strings.Replace(pendingPod, `"containers":[{"name":"app"}]`, `"nodeName":"node-a","containers":[{"name":"app"}]`, 1)
	scheduled = strings.Replace(scheduled, `"status":"False","reason":"Unschedulable"`, `"status":"True","reason":"Scheduled"`, 1)
	got, err := AssessNative(target, []byte(scheduled))
	if err != nil || got.Assessment.Status != "UNKNOWN" || len(got.Assessment.Findings) != 0 || got.Assessment.RecoveryVerified {
		t.Fatalf("binding is not workload health: %+v %v", got, err)
	}
}

func TestPendingSchedulingRejectsContradictoryOrIncompleteInput(t *testing.T) {
	target, _ := fixture()
	cases := map[string]string{
		"wrong uid":           strings.Replace(pendingPod, "pod-uid-1", "other", 1),
		"wrong phase":         strings.Replace(pendingPod, "Pending", "Running", 1),
		"no condition":        strings.Replace(pendingPod, "PodScheduled", "Ready", 1),
		"alias condition":     strings.Replace(pendingPod, "PodScheduled", "podscheduled", 1),
		"alias key":           strings.Replace(pendingPod, `"conditions"`, `"Conditions"`, 1),
		"wrong reason":        strings.Replace(pendingPod, "Unschedulable", "SchedulingGated", 1),
		"wrong status":        strings.Replace(pendingPod, "False", "True", 1),
		"duplicate condition": strings.Replace(pendingPod, `"conditions":[`, `"conditions":[{"type":"PodScheduled","status":"True"},`, 1),
		"node already bound":  strings.Replace(pendingPod, `"containers":[`, `"nodeName":"node-a","containers":[`, 1),
		"init running":        strings.Replace(pendingPod, `"conditions":[`, `"initContainerStatuses":[{"name":"init"}],"conditions":[`, 1),
		"null statuses":       strings.Replace(pendingPod, `"conditions":[`, `"containerStatuses":null,"conditions":[`, 1),
		"bad container":       strings.Replace(pendingPod, `"name":"app"`, `"name":"Bad"`, 1),
	}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := AssessNative(target, []byte(raw))
			if err == nil || got.RawSHA256 != "" || len(got.Assessment.Findings) != 0 {
				t.Fatalf("bad scheduling input admitted: %+v %v", got, err)
			}
		})
	}
}
