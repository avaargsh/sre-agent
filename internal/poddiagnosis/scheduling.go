package poddiagnosis

import (
	"encoding/json"
	"strings"
)

// preContainerAssessment admits only the explicit Pending boundary in which
// no container statuses exist yet. A Pod-level finding deliberately has no
// container name. Unschedulable is a signal, not a claim of CPU exhaustion:
// the scheduler reason/message is not sufficient to authenticate root cause.
func preContainerAssessment(expected Target, s Snapshot, spec, status nativeObject) (Report, error) {
	r := Report{Status: "UNKNOWN", Reason: "no recognized failure signal; health and recovery remain unverified", Findings: []Finding{}}
	if strings.TrimSpace(expected.Namespace) == "" || strings.TrimSpace(expected.Name) == "" ||
		strings.TrimSpace(expected.UID) == "" || expected != s.Target ||
		strings.TrimSpace(s.ResourceVersion) == "" || s.Phase != "Pending" ||
		len(s.Containers) == 0 || len(s.Containers) > 128 {
		return Report{}, errInvalidPod
	}
	names := map[string]bool{}
	for _, name := range s.Containers {
		if len(name) > 63 || !containerNamePattern.MatchString(name) || names[name] {
			return Report{}, errInvalidPod
		}
		names[name] = true
	}
	for _, key := range []string{"containerStatuses", "initContainerStatuses", "ephemeralContainerStatuses"} {
		if _, ok := status[key]; ok {
			entries, err := field[[]json.RawMessage](status, key)
			if err != nil || len(entries) != 0 {
				return Report{}, errInvalidPod
			}
		}
	}
	node := ""
	if _, ok := spec["nodeName"]; ok {
		var err error
		node, err = field[string](spec, "nodeName")
		if err != nil || (node != "" && strings.TrimSpace(node) != node) {
			return Report{}, errInvalidPod
		}
	}
	conditions, err := field[[]json.RawMessage](status, "conditions")
	if err != nil || len(conditions) == 0 || len(conditions) > 128 {
		return Report{}, errInvalidPod
	}
	found := false
	for _, raw := range conditions {
		m, err := object(raw, "type", "status", "reason")
		if err != nil {
			return Report{}, errInvalidPod
		}
		typ, e1 := field[string](m, "type")
		value, e2 := field[string](m, "status")
		if e1 != nil || e2 != nil || strings.TrimSpace(typ) == "" ||
			(value != "True" && value != "False" && value != "Unknown") {
			return Report{}, errInvalidPod
		}
		if strings.EqualFold(typ, "PodScheduled") && typ != "PodScheduled" {
			return Report{}, errInvalidPod
		}
		if typ != "PodScheduled" {
			continue
		}
		if found {
			return Report{}, errInvalidPod
		}
		found = true
		reason := ""
		if _, ok := m["reason"]; ok {
			reason, err = field[string](m, "reason")
			if err != nil {
				return Report{}, errInvalidPod
			}
		}
		switch {
		case value == "False" && reason == "Unschedulable" && node == "":
			r.Status = "SIGNALS_PRESENT"
			r.Reason = "pod scheduling signal requires independent investigation"
			r.Findings = append(r.Findings, Finding{Code: "PodUnschedulable", TemporalScope: "current"})
		case value == "True" && node != "" && reason != "Unschedulable":
			// A scheduler binding does not establish workload health.
		default:
			return Report{}, errInvalidPod
		}
	}
	if !found {
		return Report{}, errInvalidPod
	}
	return r, nil
}
