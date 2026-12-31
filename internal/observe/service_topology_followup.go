package observe

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"reflect"
	"strings"
	"time"

	"github.com/avaargsh/sre-agent/internal/sourcejson"
	"github.com/avaargsh/sre-agent/internal/workloadtopology"
)

const ServiceTopologySchema = "sre.alert-service-topology/v1"

// The first version is deliberately limited to one IPv4 TCP port and one
// endpoint per previously observed Pod. Missing/extra references are UNKNOWN,
// rather than evidence of an empty or healthy traffic path.
type ServiceTopologyLink struct {
	SliceName     string `json:"slice_name"`
	SliceUID      string `json:"slice_uid"`
	SliceRV       string `json:"slice_resource_version"`
	PodName       string `json:"pod_name"`
	PodUID        string `json:"pod_uid"`
	PodRV         string `json:"pod_resource_version"`
	AddressSHA256 string `json:"address_sha256"`
	Ready         bool   `json:"ready"`
}
type ServiceTopologyFollowup struct {
	SchemaVersion       string                `json:"schema_version"`
	Status              string                `json:"status"`
	IncidentID          string                `json:"incident_id"`
	ParentBundleSHA256  string                `json:"parent_bundle_sha256"`
	OwnershipSHA256     string                `json:"ownership_sha256"`
	Target              ServiceTarget         `json:"target"`
	ExpectedTargetPort  int                   `json:"expected_target_port"`
	ExpectedSelector    map[string]string     `json:"expected_selector"`
	ServiceRV           string                `json:"service_resource_version"`
	SliceListRV         string                `json:"endpoint_slice_list_resource_version"`
	ServiceSHA256       string                `json:"service_sha256"`
	SlicesSHA256        string                `json:"endpoint_slices_sha256"`
	ObservedAt          string                `json:"observed_at"`
	ReadyEndpoints      int                   `json:"ready_endpoints"`
	Links               []ServiceTopologyLink `json:"links"`
	SourceAuthenticated bool                  `json:"source_authenticated"`
	RootCauseVerified   bool                  `json:"root_cause_verified"`
	RecoveryVerified    bool                  `json:"recovery_verified"`
	ExecutionAuthorized bool                  `json:"execution_authorized"`
}

func ownershipDigest(o OwnershipFollowup) string {
	raw, _ := json.Marshal(o)
	return digestSource(append(raw, '\n'))
}
func validDigest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s
}
func validTopologyRV(s string) bool { return boundedVersion(s) && s != "0" }

func VerifyServiceTopology(a ReadinessAnchor, r ReadinessFollowup, o OwnershipFollowup, c ServiceEndpointsConfig, v ServiceTopologyFollowup) error {
	if VerifyOwnershipFollowup(a, r, o) != nil || validateServiceEndpointsSelection(c.Target, c.ExpectedTargetPort, c.ExpectedSelector) != nil || c.Target.Namespace != a.Namespace ||
		v.SchemaVersion != ServiceTopologySchema || v.Status != "LINKED" || v.IncidentID != a.IncidentID || v.ParentBundleSHA256 != a.BundleSHA256 || v.OwnershipSHA256 != ownershipDigest(o) ||
		v.Target != c.Target || v.ExpectedTargetPort != c.ExpectedTargetPort || !reflect.DeepEqual(v.ExpectedSelector, c.ExpectedSelector) ||
		!validTopologyRV(v.ServiceRV) || !validTopologyRV(v.SliceListRV) || !validDigest(v.ServiceSHA256) || !validDigest(v.SlicesSHA256) ||
		v.SourceAuthenticated || v.RootCauseVerified || v.RecoveryVerified || v.ExecutionAuthorized || len(v.Links) != len(r.Pods) {
		return unknownf("invalid Service topology binding")
	}
	t, e := parseCaptureTime(v.ObservedAt)
	parent, _ := parseCaptureTime(o.ObservedAt)
	if e != nil || t.Before(parent) || t.Sub(a.ObservedAt) > maxFollowupAge {
		return unknownf("Service topology expired")
	}
	workloadUIDs := map[string]bool{}
	for _, c := range o.Chains {
		workloadUIDs[c.Deployment.UID] = true
		workloadUIDs[c.ReplicaSet.UID] = true
		workloadUIDs[c.Pod.UID] = true
	}
	if workloadUIDs[v.Target.UID] {
		return unknownf("Service UID aliases workload")
	}
	byUID := map[string]ServiceTopologyLink{}
	byName := map[string]string{}
	addresses := map[string]bool{}
	ready := 0
	for i, l := range v.Links {
		p := r.Pods[i]
		if l.PodUID != p.UID || l.PodName != p.Name || l.PodRV != p.ResourceVersion ||
			(p.ReadyCondition != "True" && p.ReadyCondition != "False") || l.Ready != (p.ReadyCondition == "True") ||
			!podNameOK(l.SliceName) || !eventSelectorUID.MatchString(l.SliceUID) || workloadUIDs[l.SliceUID] || l.SliceUID == v.Target.UID || !validTopologyRV(l.SliceRV) || !validDigest(l.AddressSHA256) || addresses[l.AddressSHA256] {
			return unknownf("invalid Service/Pod target link")
		}
		if old, ok := byUID[l.SliceUID]; ok && (old.SliceName != l.SliceName || old.SliceRV != l.SliceRV) {
			return unknownf("inconsistent slice identity")
		}
		if uid, ok := byName[l.SliceName]; ok && uid != l.SliceUID {
			return unknownf("replaced slice")
		}
		byUID[l.SliceUID] = l
		byName[l.SliceName] = l.SliceUID
		addresses[l.AddressSHA256] = true
		if l.Ready {
			ready++
		}
	}
	if ready != v.ReadyEndpoints {
		return unknownf("endpoint readiness counter mismatch")
	}
	return nil
}

type topologyService struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Spec       struct {
		Type       string   `json:"type"`
		ClusterIP  string   `json:"clusterIP"`
		IPFamilies []string `json:"ipFamilies"`
		Ports      []struct {
			Name     string `json:"name"`
			Protocol string `json:"protocol"`
		} `json:"ports"`
	} `json:"spec"`
}
type topologyReference struct {
	APIVersion      string `json:"apiVersion"`
	Kind            string `json:"kind"`
	Namespace       string `json:"namespace"`
	Name            string `json:"name"`
	UID             string `json:"uid"`
	ResourceVersion string `json:"resourceVersion"`
	FieldPath       string `json:"fieldPath"`
}
type topologySlices struct {
	APIVersion string `json:"apiVersion"`
	Items      []struct {
		Metadata struct {
			Name            string `json:"name"`
			UID             string `json:"uid"`
			ResourceVersion string `json:"resourceVersion"`
			OwnerReferences []struct {
				APIVersion string `json:"apiVersion"`
				Kind       string `json:"kind"`
				Name       string `json:"name"`
				UID        string `json:"uid"`
				Controller *bool  `json:"controller"`
			} `json:"ownerReferences"`
		} `json:"metadata"`
		AddressType string `json:"addressType"`
		Ports       []struct {
			Name     *string `json:"name"`
			Protocol *string `json:"protocol"`
			Port     *int    `json:"port"`
		} `json:"ports"`
		Endpoints []struct {
			Addresses  []string `json:"addresses"`
			Conditions struct {
				Ready       *bool `json:"ready"`
				Terminating *bool `json:"terminating"`
			} `json:"conditions"`
			TargetRef *topologyReference `json:"targetRef"`
		} `json:"endpoints"`
	} `json:"items"`
}
type topologyPod struct {
	Metadata struct {
		Labels sourceLabels `json:"labels"`
	} `json:"metadata"`
	Status struct {
		PodIP      string `json:"podIP"`
		Phase      string `json:"phase"`
		Conditions []struct {
			Type   string `json:"type"`
			Status string `json:"status"`
		} `json:"conditions"`
		PodIPs []struct {
			IP string `json:"ip"`
		} `json:"podIPs"`
	} `json:"status"`
}

func topologyDecode(raw []byte, out any) error {
	if sourcejson.Validate(raw) != nil || sourcejson.ValidateCanonicalFields(raw, out) != nil || json.Unmarshal(raw, out) != nil {
		return unknownf("invalid topology source")
	}
	return nil
}
func ipv4(s string) bool {
	ip, e := netip.ParseAddr(s)
	return e == nil && ip.Is4() && ip.String() == s && !ip.IsUnspecified()
}

// projectServiceLinks adds the binding that the general EndpointSlice oracle
// intentionally does not infer. Its inputs have already passed the native
// Service/EndpointSlice replay and pinned workload ownership verifier.
func projectServiceLinks(c ServiceEndpointsConfig, r ReadinessFollowup, svcRaw, slicesRaw []byte, pods map[string][]byte) ([]ServiceTopologyLink, error) {
	var svc topologyService
	var list topologySlices
	if topologyDecode(svcRaw, &svc) != nil || topologyDecode(slicesRaw, &list) != nil ||
		svc.APIVersion != "v1" || svc.Kind != "Service" || svc.Spec.Type != "ClusterIP" || !ipv4(svc.Spec.ClusterIP) ||
		!reflect.DeepEqual(svc.Spec.IPFamilies, []string{"IPv4"}) || len(svc.Spec.Ports) != 1 || svc.Spec.Ports[0].Protocol != "TCP" || list.APIVersion != "discovery.k8s.io/v1" || len(list.Items) > maxOwnershipPods {
		return nil, unknownf("unsupported Service topology")
	}
	byPod := map[string]PodReadiness{}
	for _, p := range r.Pods {
		byPod[p.UID] = p
	}
	linked := map[string]ServiceTopologyLink{}
	for _, s := range list.Items {
		m := s.Metadata
		owners := m.OwnerReferences
		if len(owners) != 1 || owners[0].APIVersion != "v1" || owners[0].Kind != "Service" || owners[0].Name != c.Target.Name || owners[0].UID != c.Target.UID || owners[0].Controller == nil || !*owners[0].Controller ||
			s.AddressType != "IPv4" || len(s.Ports) != 1 || s.Ports[0].Port == nil || *s.Ports[0].Port != c.ExpectedTargetPort || s.Ports[0].Protocol == nil || *s.Ports[0].Protocol != "TCP" {
			return nil, unknownf("invalid slice Service owner or port")
		}
		portName := ""
		if s.Ports[0].Name != nil {
			portName = *s.Ports[0].Name
		}
		if portName != svc.Spec.Ports[0].Name {
			return nil, unknownf("slice port name mismatch")
		}
		for _, ep := range s.Endpoints {
			ref := ep.TargetRef
			if ref == nil || ref.APIVersion != "" && ref.APIVersion != "v1" || ref.Kind != "Pod" || ref.Namespace != c.Target.Namespace || len(ep.Addresses) != 1 || !ipv4(ep.Addresses[0]) || ep.Conditions.Ready == nil || ep.Conditions.Terminating != nil && *ep.Conditions.Terminating {
				return nil, unknownf("ambiguous endpoint target")
			}
			p, ok := byPod[ref.UID]
			if !ok || p.Name != ref.Name || (ref.ResourceVersion != "" && ref.ResourceVersion != p.ResourceVersion) || ref.FieldPath != "" || linked[p.UID].PodUID != "" || (p.ReadyCondition != "True" && p.ReadyCondition != "False") || *ep.Conditions.Ready != (p.ReadyCondition == "True") {
				return nil, unknownf("endpoint does not match the pinned Pod")
			}
			var pod topologyPod
			if topologyDecode(pods[p.UID], &pod) != nil || pod.Status.PodIP != ep.Addresses[0] || len(pod.Status.PodIPs) != 1 || pod.Status.PodIPs[0].IP != pod.Status.PodIP {
				return nil, unknownf("endpoint address differs from pinned Pod IP")
			}
			readyCount := 0
			for _, condition := range pod.Status.Conditions {
				if condition.Type == "Ready" {
					readyCount++
					if condition.Status != p.ReadyCondition {
						return nil, unknownf("pinned Pod Ready condition mismatch")
					}
				}
			}
			if readyCount != 1 || pod.Status.Phase != p.Phase {
				return nil, unknownf("pinned Pod readiness unavailable")
			}
			for k, v := range c.ExpectedSelector {
				if actual, ok := pod.Metadata.Labels[k]; !ok || actual != v {
					return nil, unknownf("Pod does not match Service selector")
				}
			}
			linked[p.UID] = ServiceTopologyLink{m.Name, m.UID, m.ResourceVersion, p.Name, p.UID, p.ResourceVersion, digestSource([]byte(ep.Addresses[0])), *ep.Conditions.Ready}
		}
	}
	if len(linked) != len(r.Pods) {
		return nil, unknownf("incomplete Service target set")
	}
	links := make([]ServiceTopologyLink, 0, len(r.Pods))
	for _, p := range r.Pods {
		links = append(links, linked[p.UID])
	}
	return links, nil
}

// CollectServiceTopology reuses the existing Service capture, then confirms
// the complete pinned workload snapshot by exact source digest. This is not
// an atomic read or proof of Service dataplane reachability.
func CollectServiceTopology(ctx context.Context, c ServiceEndpointsConfig, a ReadinessAnchor, r ReadinessFollowup, o OwnershipFollowup) (ServiceTopologyFollowup, error) {
	var zero ServiceTopologyFollowup
	if VerifyOwnershipFollowup(a, r, o) != nil || c.Target.Namespace != a.Namespace {
		return zero, unknownf("ineligible Service topology parent")
	}
	u, e := validateServiceEndpointsConfig(c)
	if e != nil {
		return zero, e
	}
	parent, _ := parseCaptureTime(o.ObservedAt)
	now := time.Now().UTC()
	if now.Before(parent) || now.Sub(a.ObservedAt) > maxFollowupAge {
		return zero, unknownf("expired Service topology parent")
	}
	ctx, cancel := context.WithTimeout(ctx, maxCollectionDuration)
	defer cancel()
	obs, e := CollectServiceEndpoints(ctx, c)
	if e != nil {
		return zero, e
	}
	if obs.Report.Classification != "READY_ENDPOINTS_OBSERVED" && obs.Report.Classification != "NO_READY_ENDPOINTS_OBSERVED" {
		return zero, unknownf("Service config differs from baseline")
	}
	hc := client(Config{Client: c.Client})
	snaps := map[string]workloadtopology.Snapshot{}
	read := func(s workloadtopology.Source) (workloadtopology.Snapshot, error) {
		if raw, ok := snaps[s.UID]; ok {
			return raw, nil
		}
		path := "/apis/apps/v1/namespaces/" + a.Namespace + "/" + strings.ToLower(s.Kind) + "s/" + s.Name
		if s.Kind == "Pod" {
			path = "/api/v1/namespaces/" + a.Namespace + "/pods/" + s.Name
		}
		raw, err := getRawJSON(ctx, hc, u, path, c.BearerToken)
		if err != nil || digestSource(raw) != s.SHA256 {
			return workloadtopology.Snapshot{}, unknownf("pinned workload source changed")
		}
		v := workloadtopology.Snapshot{Raw: raw, SHA256: s.SHA256}
		snaps[s.UID] = v
		return v, nil
	}
	pods := map[string][]byte{}
	for i, chain := range o.Chains {
		d, e := read(chain.Deployment)
		if e != nil {
			return zero, e
		}
		rs, e := read(chain.ReplicaSet)
		if e != nil {
			return zero, e
		}
		p, e := read(chain.Pod)
		if e != nil {
			return zero, e
		}
		rep, e := workloadtopology.Verify(chainTarget(a, r.Pods[i]), d, rs, p)
		if e != nil || !reflect.DeepEqual(rep.Sources, []workloadtopology.Source{chain.Deployment, chain.ReplicaSet, chain.Pod}) {
			return zero, unknownf("ownership source projection mismatch")
		}
		var dep deployment
		if topologyDecode(d.Raw, &dep) != nil || len(dep.Spec.Selector.MatchExpressions) != 0 || !reflect.DeepEqual(map[string]string(dep.Spec.Selector.MatchLabels), c.ExpectedSelector) {
			return zero, unknownf("Deployment selector differs from Service baseline")
		}
		pods[chain.Pod.UID] = p.Raw
	}
	links, e := projectServiceLinks(c, r, obs.ServiceBeforeRaw, obs.EndpointSlicesRaw, pods)
	if e != nil {
		return zero, e
	}
	out := ServiceTopologyFollowup{SchemaVersion: ServiceTopologySchema, Status: "LINKED", IncidentID: a.IncidentID, ParentBundleSHA256: a.BundleSHA256, OwnershipSHA256: ownershipDigest(o),
		Target: c.Target, ExpectedTargetPort: c.ExpectedTargetPort, ExpectedSelector: cloneSelector(c.ExpectedSelector), ServiceRV: obs.Report.ServiceResourceVersion, SliceListRV: obs.Report.EndpointSliceListResourceVersion, ServiceSHA256: obs.Report.ServiceBeforeSHA256, SlicesSHA256: obs.Report.EndpointSlicesSHA256, ObservedAt: time.Now().UTC().Format(time.RFC3339Nano), ReadyEndpoints: obs.Report.ReadyEndpoints, Links: links}
	if ctx.Err() != nil || VerifyServiceTopology(a, r, o, c, out) != nil {
		return zero, unknownf("Service topology changed or expired")
	}
	return out, nil
}
