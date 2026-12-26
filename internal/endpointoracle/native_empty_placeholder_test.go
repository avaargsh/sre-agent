package endpointoracle

import (
	"strings"
	"testing"
)

// The actual Kubernetes 1.34.1 EndpointSlice controller produces a single
// owner-bound placeholder with both endpoints and ports explicitly null.
// This only describes the supplied source, never authenticated provenance.
func TestNativeEmptyControllerPlaceholderIsSourceOnly(t *testing.T) {
	const good = `{"apiVersion":"discovery.k8s.io/v1","kind":"EndpointSliceList","metadata":{"resourceVersion":"218"},"items":[{"metadata":{"name":"checkout-8nk9v","namespace":"demo","uid":"slice-1","resourceVersion":"218","labels":{"endpointslice.kubernetes.io/managed-by":"endpointslice-controller.k8s.io","kubernetes.io/service-name":"checkout-api"},"ownerReferences":[{"apiVersion":"v1","kind":"Service","name":"checkout-api","uid":"service-uid-1","controller":true,"blockOwnerDeletion":true}]},"addressType":"IPv4","endpoints":null,"ports":null}]}`
	cases := []struct {
		name, raw string
		wantErr   bool
	}{
		{"native-placeholder", good, false},
		{"missing-endpoints", strings.Replace(good, `"endpoints":null,`, "", 1), true},
		{"wrong-manager", strings.Replace(good, "endpointslice-controller.k8s.io", "custom-controller", 1), true},
		{"wrong-service-uid", strings.Replace(good, "service-uid-1", "service-uid-old", 1), true},
		{"not-controller-owner", strings.Replace(good, `"controller":true`, `"controller":false`, 1), true},
		{"missing-block-owner", strings.Replace(good, `,"blockOwnerDeletion":true`, "", 1), true},
		{"wrong-api-version", strings.Replace(good, "discovery.k8s.io/v1", "discovery.k8s.io/v1beta1", 1), true},
		{"missing-ports", strings.Replace(good, `,"ports":null`, "", 1), true},
		{"present-ports", strings.Replace(good, `"ports":null`, `"ports":[{"port":8080}]`, 1), true},
		{"non-ip", strings.Replace(good, "IPv4", "FQDN", 1), true},
		{"deleting", strings.Replace(good, `"name":"checkout-8nk9v"`, `"name":"checkout-8nk9v","deletionTimestamp":"2026-12-26T09:06:57Z"`, 1), true},
		{"zero-item-rv", strings.Replace(good, `"uid":"slice-1","resourceVersion":"218"`, `"uid":"slice-1","resourceVersion":"0"`, 1), true},
		{"multiple-placeholders", strings.Replace(good, `}]}`, `},{"metadata":{"name":"other","namespace":"demo","uid":"slice-other","resourceVersion":"219","labels":{"kubernetes.io/service-name":"checkout-api"}},"addressType":"IPv4","endpoints":[]}]}`, 1), true},
		{"missing-item-rv", strings.Replace(good, `"uid":"slice-1","resourceVersion":"218"`, `"uid":"slice-1"`, 1), true},
		{"ambiguous-case", strings.Replace(good, `"endpoints":null`, `"Endpoints":null`, 1), true},
		{"unknown-ports-case", strings.Replace(good, `"ports":null`, `"Ports":null`, 1), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := inspect([]byte(tc.raw), "demo", "checkout-api", "service-uid-1")
			if tc.wantErr {
				if err == nil {
					t.Fatalf("unsafe placeholder accepted: %+v", got)
				}
				return
			}
			if err != nil || got.ready != 0 || got.version != "218" {
				t.Fatalf("real controller placeholder not observed: %+v %v", got, err)
			}
		})
	}
}
