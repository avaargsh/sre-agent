package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"unicode/utf8"

	"github.com/avaargsh/sre-agent/internal/alertintake"
	"github.com/avaargsh/sre-agent/internal/evidence"
)

// An immutable local binding is published after the verified bundle. The
// directory is an operator-controlled, private filesystem, not a trust root.
type alertDeliveryBinding struct {
	SchemaVersion    string `json:"schema_version"`
	DeliveryKey      string `json:"delivery_key"`
	IncidentID       string `json:"incident_id"`
	RawAlertSHA256   string `json:"raw_alert_sha256"`
	PlanFileSHA256   string `json:"plan_file_sha256"`
	BundleSHA256     string `json:"bundle_sha256"`
	BundleFileSHA256 string `json:"bundle_file_sha256"`
}

type alertDeliveryReceipt struct {
	alertDeliveryBinding
	Status              string `json:"status"`
	BundlePath          string `json:"bundle_path"`
	FreshObservation    bool   `json:"fresh_observation"`
	SourceAuthenticated bool   `json:"source_authenticated"`
	AuthorizesExecution bool   `json:"authorizes_execution"`
	RootCauseVerified   bool   `json:"root_cause_verified"`
	RecoveryVerified    bool   `json:"recovery_verified"`
}

func deliveryKey(plan alertintake.Plan, frozen []byte, args []string) string {
	// JSON arrays avoid delimiter ambiguity. Exact delivery bytes and the
	// configured read profile (including paths, not credential contents)
	// are independent of the incident correlation ID.
	fields := append([]string{"sre.alert-delivery-key/v1", plan.IncidentID, plan.RawSHA256, sha256hex(frozen)}, args...)
	raw, _ := json.Marshal(fields)
	return sha256hex(raw)
}

func deliveryExists(path string) (bool, error) {
	_, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	return err == nil, err
}

func deliveryBinding(key string, original, frozen, bundle []byte, target alertintake.Target, query string) (alertDeliveryBinding, error) {
	review, err := reviewLinkedEvidence(original, frozen, bundle, target, query)
	if err != nil {
		return alertDeliveryBinding{}, err
	}
	return alertDeliveryBinding{
		SchemaVersion: "sre.alert-delivery/v1", DeliveryKey: key, IncidentID: review.IncidentID,
		RawAlertSHA256: review.RawAlertSHA256, PlanFileSHA256: review.PlanFileSHA256,
		BundleSHA256: review.CanonicalBundleSHA256, BundleFileSHA256: sha256hex(bundle),
	}, nil
}

func encodeDeliveryBinding(binding alertDeliveryBinding) []byte {
	raw, _ := json.Marshal(binding)
	return append(raw, '\n')
}

func emitDeliveryReceipt(stdout, stderr io.Writer, binding alertDeliveryBinding, path, status string) int {
	receipt := alertDeliveryReceipt{alertDeliveryBinding: binding, Status: status,
		BundlePath: path, FreshObservation: status == "COLLECTED"}
	if err := json.NewEncoder(stdout).Encode(receipt); err != nil {
		fmt.Fprintln(stderr, "cannot print delivery receipt")
		return 1
	}
	return 0
}

// Collect one exact notification/profile at a time on a single local
// filesystem. A surviving claim or partial publication is UNKNOWN, never an
// invitation to retry automatically after a crash. No distributed guarantee.
func investigateAlertDelivery(dir string, original, frozen []byte, plan alertintake.Plan, args []string, query string, stdout, stderr io.Writer) int {
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return alertEvidenceUnknown(stderr, "invalid dedup directory")
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return alertEvidenceUnknown(stderr, "dedup directory must be existing, private and not a symlink")
	}
	for _, arg := range args {
		if !utf8.ValidString(arg) {
			return alertEvidenceUnknown(stderr, "invalid UTF-8 in operator profile")
		}
	}
	key := deliveryKey(plan, frozen, args)
	bundlePath := filepath.Join(absolute, "delivery-"+key+".json")
	bindingPath := filepath.Join(absolute, "delivery-"+key+".binding.json")
	claim := filepath.Join(absolute, "delivery-"+key+".claim")

	// Both immutable artifacts are required. A valid old bundle alone is not
	// evidence of which original delivery/read profile produced it.
	reuse := func() (bool, int) {
		hasBundle, err1 := deliveryExists(bundlePath)
		hasBinding, err2 := deliveryExists(bindingPath)
		if err1 != nil || err2 != nil || hasBundle != hasBinding {
			return true, alertEvidenceUnknown(stderr, "incomplete or unavailable delivery publication")
		}
		if !hasBundle {
			return false, 0
		}
		bundle, err1 := boundedAlertFile(bundlePath, evidence.MaxBundleBytes)
		bindingRaw, err2 := boundedAlertFile(bindingPath, 4096)
		if err1 != nil || err2 != nil {
			return true, alertEvidenceUnknown(stderr, "cached delivery artifacts unreadable")
		}
		binding, err := deliveryBinding(key, original, frozen, bundle, plan.Target, query)
		if err != nil || !bytes.Equal(bindingRaw, encodeDeliveryBinding(binding)) {
			return true, alertEvidenceUnknown(stderr, "cached delivery binding mismatch")
		}
		return true, emitDeliveryReceipt(stdout, stderr, binding, bundlePath, "REUSED")
	}
	if found, code := reuse(); found {
		return code
	}
	// Mkdir is create-only across cooperating processes on a local FS.
	if err := os.Mkdir(claim, 0700); err != nil {
		// First worker may have completed publication in the meantime.
		if found, code := reuse(); found {
			return code
		}
		return alertEvidenceUnknown(stderr, "delivery in progress, interrupted, or claim unavailable")
	}
	defer os.Remove(claim)
	if found, code := reuse(); found {
		return code
	}
	stage, err := os.MkdirTemp(absolute, ".sre-alert-delivery-")
	if err != nil {
		return alertEvidenceUnknown(stderr, "cannot prepare private delivery staging")
	}
	defer os.RemoveAll(stage)
	staged := filepath.Join(stage, "bundle.json")
	forwarded := append(append([]string(nil), args...), "--out", staged)
	if code := investigate(forwarded, io.Discard, stderr); code != 0 {
		return code
	}
	bundle, err := boundedAlertFile(staged, evidence.MaxBundleBytes)
	if err != nil {
		return alertEvidenceUnknown(stderr, "collected delivery evidence unavailable")
	}
	binding, err := deliveryBinding(key, original, frozen, bundle, plan.Target, query)
	if err != nil {
		return alertEvidenceUnknown(stderr, "collected delivery evidence failed offline review")
	}
	// A complete binding is the publication marker. If either publish
	// fails, do not overwrite/delete any prior artifacts on subsequent runs.
	if err := publishAlertPlan(bundlePath, bundle); err != nil {
		return alertEvidenceUnknown(stderr, "cannot publish delivery bundle")
	}
	if err := publishAlertPlan(bindingPath, encodeDeliveryBinding(binding)); err != nil {
		return alertEvidenceUnknown(stderr, "cannot publish delivery binding")
	}
	return emitDeliveryReceipt(stdout, stderr, binding, bundlePath, "COLLECTED")
}
