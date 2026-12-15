package observe

import (
	"strings"
	"testing"
)

func TestServiceTopologyRequiresExactPodTargetAndAddress(t *testing.T) {
	c := ServiceEndpointsConfig{Target: ServiceTarget{"demo", "checkout", "svc1"}, ExpectedTargetPort: 8080, ExpectedSelector: map[string]string{"app": "checkout"}}
	r := ReadinessFollowup{Pods: []PodReadiness{{PodIdentity: PodIdentity{UID: "p1", Name: "checkout-0", Phase: "Running"}, ResourceVersion: "12", ReadyCondition: "False"}}}
	svc := `{"apiVersion":"v1","kind":"Service","spec":{"type":"ClusterIP","clusterIP":"10.1.0.1","ipFamilies":["IPv4"],"ports":[{"name":"http","protocol":"TCP"}]}}`
	pod := `{"metadata":{"labels":{"app":"checkout"}},"status":{"phase":"Running","podIP":"10.0.0.1","podIPs":[{"ip":"10.0.0.1"}],"conditions":[{"type":"Ready","status":"False"}]}}`
	slices := `{"apiVersion":"discovery.k8s.io/v1","items":[{"metadata":{"name":"checkout-slice","uid":"s1","resourceVersion":"13","ownerReferences":[{"apiVersion":"v1","kind":"Service","name":"checkout","uid":"svc1","controller":true}]},"addressType":"IPv4","ports":[{"name":"http","protocol":"TCP","port":8080}],"endpoints":[{"addresses":["10.0.0.1"],"conditions":{"ready":false},"targetRef":{"kind":"Pod","namespace":"demo","name":"checkout-0","uid":"p1"}}]}]}`
	for _, tc := range []struct {
		name, old, new string
		target         int
	}{
		{"valid", "", "", 0},
		{"wrong-target-rv", `"uid":"p1"`, `"uid":"p1","resourceVersion":"99"`, 1},
		{"container-target", `"uid":"p1"`, `"uid":"p1","fieldPath":"spec.containers{checkout}"`, 1},
		{"wrong-uid", `"uid":"p1"`, `"uid":"other"`, 1},
		{"wrong-name", `"name":"checkout-0"`, `"name":"other"`, 1},
		{"cross-namespace", `"namespace":"demo"`, `"namespace":"other"`, 1},
		{"wrong-kind", `"kind":"Pod"`, `"kind":"Node"`, 1},
		{"alias-target", `"targetRef"`, `"TARGETREF"`, 1},
		{"wrong-address", "10.0.0.1", "10.0.0.3", 1},
		{"wrong-port", `"port":8080`, `"port":8081`, 1},
		{"wrong-owner", `"uid":"svc1"`, `"uid":"svc2"`, 1},
		{"non-controller", `"controller":true`, `"controller":false`, 1},
		{"wrong-ready", `"ready":false`, `"ready":true`, 1},
		{"terminating", `"ready":false`, `"ready":false,"terminating":true`, 1},
		{"wrong-pod-label", `"app":"checkout"`, `"app":"other"`, 2},
		{"stale-pod-ready", `"status":"False"`, `"status":"True"`, 2},
		{"wrong-family", `"ipFamilies":["IPv4"]`, `"ipFamilies":["IPv6"]`, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b, d := svc, slices, pod
			switch tc.target {
			case 1:
				b = strings.Replace(b, tc.old, tc.new, 1)
			case 2:
				d = strings.Replace(d, tc.old, tc.new, 1)
			case 3:
				a = strings.Replace(a, tc.old, tc.new, 1)
			}
			links, e := projectServiceLinks(c, r, []byte(a), []byte(b), map[string][]byte{"p1": []byte(d)})
			if tc.target == 0 {
				if e != nil || len(links) != 1 || links[0].PodUID != "p1" || links[0].Ready || links[0].AddressSHA256 != digestSource([]byte("10.0.0.1")) {
					t.Fatalf("wrong projection %+v %v", links, e)
				}
			} else if e == nil {
				t.Fatalf("invalid link accepted %+v", links)
			}
		})
	}
}
