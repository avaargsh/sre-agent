// This file is compiled only in a disposable, commit-pinned CCP worktree.
// Linux CPU fixture: production provider + production gRPC client; synthetic
// gRPC server and NVML/SMI commands. Never connect to an actual kubelet.
package provider

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/avaargsh/compute-control-panel/internal/gpuobservation"
	"google.golang.org/grpc"
	podresourcesv1 "k8s.io/kubelet/pkg/apis/podresources/v1"
)

type sreTransferServer struct {
	podresourcesv1.UnimplementedPodResourcesListerServer
	dir, namespace string
	calls          atomic.Int32
}

func (s *sreTransferServer) wait(ctx context.Context) error {
	s.calls.Add(1)
	if err := os.WriteFile(filepath.Join(s.dir, "list-ready"), nil, 0600); err != nil {
		return err
	}
	// Hold the actual observation open until Python has captured the
	// EndpointSlice List (or changed the Node revision). Do not edit clocks.
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(filepath.Join(s.dir, "release")); err == nil {
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

func (s *sreTransferServer) fixture() *gpuobservation.PodResourcesResponse {
	local := gpuobservation.ContainerResources{
		Name:    "checkout",
		Devices: []gpuobservation.PluginDeviceGroup{{ResourceName: "nvidia.com/gpu", DeviceIDs: []string{"synthetic-opaque-device"}}},
		Claims:  []gpuobservation.ClaimReference{{Namespace: s.namespace, Name: "synthetic-claim"}},
	}
	foreign := gpuobservation.ContainerResources{
		Name:    "private",
		Devices: []gpuobservation.PluginDeviceGroup{{ResourceName: "nvidia.com/gpu", DeviceIDs: []string{"foreign-private-device"}}},
		Claims:  []gpuobservation.ClaimReference{{Namespace: "foreign-fixture", Name: "foreign-private-claim"}},
	}
	return &gpuobservation.PodResourcesResponse{Pods: []gpuobservation.PodResources{
		{Namespace: s.namespace, Name: "checkout-fixture-0", Containers: []gpuobservation.ContainerResources{local}},
		{Namespace: "foreign-fixture", Name: "foreign-private-pod", Containers: []gpuobservation.ContainerResources{foreign}},
	}}
}

func (s *sreTransferServer) List(ctx context.Context, _ *podresourcesv1.ListPodResourcesRequest) (*podresourcesv1.ListPodResourcesResponse, error) {
	if err := s.wait(ctx); err != nil {
		return nil, err
	}
	wire := &podresourcesv1.ListPodResourcesResponse{}
	for _, pod := range s.fixture().Pods {
		p := &podresourcesv1.PodResources{Namespace: pod.Namespace, Name: pod.Name}
		for _, container := range pod.Containers {
			c := &podresourcesv1.ContainerResources{Name: container.Name}
			for _, device := range container.Devices {
				c.Devices = append(c.Devices, &podresourcesv1.ContainerDevices{ResourceName: device.ResourceName, DeviceIds: device.DeviceIDs})
			}
			for _, claim := range container.Claims {
				c.DynamicResources = append(c.DynamicResources, &podresourcesv1.DynamicResource{ClaimNamespace: claim.Namespace, ClaimName: claim.Name})
			}
			p.Containers = append(p.Containers, c)
		}
		wire.PodResources = append(wire.PodResources, p)
	}
	return wire, nil
}

// Deliberately separate mode for environments denying AF_UNIX. This does
// not test the production gRPC client, protocol or peer credential check.
type sreTransferInProcessReader struct{ stub *sreTransferServer }

func (r sreTransferInProcessReader) List(ctx context.Context) (*gpuobservation.PodResourcesResponse, error) {
	if err := r.stub.wait(ctx); err != nil {
		return nil, err
	}
	return r.stub.fixture(), nil
}

func TestSREControllerTransfer(t *testing.T) {
	const uuid = "GPU-00000000-0000-0000-0000-000000000001"
	dir := os.Getenv("SRE_CCP_RUN_DIR")
	api := os.Getenv("SRE_CCP_API")
	// Fixture is strictly local and uses only the disposable lab token.
	if !strings.HasPrefix(api, "https://127.0.0.1:") || !filepath.IsAbs(dir) {
		t.Fatal("requires private loopback lab")
	}
	probe, smi := filepath.Join(dir, "nvml"), filepath.Join(dir, "smi")
	if err := os.WriteFile(probe, []byte("#!/bin/sh\nprintf '"+uuid+",68719476736,67645734912,42,0,67,23\\n'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(smi, []byte("#!/bin/sh\nprintf '"+uuid+",65536,64512\\n'\n"), 0700); err != nil {
		t.Fatal(err)
	}
	stub := &sreTransferServer{dir: dir, namespace: os.Getenv("SRE_CCP_NAMESPACE")}
	var podReader gpuobservation.PodResourcesReader
	mode := os.Getenv("SRE_CCP_PODRESOURCES_MODE")
	switch mode {
	case "unix-grpc":
		// A short private path avoids the Linux Unix socket address limit.
		socketDir, err := os.MkdirTemp("", "ccp-sre-")
		if err != nil {
			t.Fatal(err)
		}
		defer os.RemoveAll(socketDir)
		socket := filepath.Join(socketDir, "k.sock")
		listener, err := net.Listen("unix", socket)
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		server := grpc.NewServer()
		podresourcesv1.RegisterPodResourcesListerServer(server, stub)
		go func() { _ = server.Serve(listener) }()
		defer server.Stop()
		// Fixture process UID, not a root-owned kubelet. This tests the
		// production client, not the production CLI's root-only policy.
		podReader = gpuobservation.NewPodResourcesGRPCReader(socket, uint32(os.Geteuid()))
	case "in-process-fixture":
		podReader = sreTransferInProcessReader{stub: stub}
	default:
		t.Fatal("invalid explicit PodResources fixture mode")
	}
	reader, err := NewServiceAccountKubernetesObservationReader(api, os.Getenv("SRE_CCP_CA"), os.Getenv("SRE_CCP_TOKEN_FILE"))
	if err != nil {
		t.Fatal("production API reader rejected fixture configuration")
	}
	cfg := gpuobservation.ScopedNodeGPUConfig{
		NodeName: os.Getenv("SRE_CCP_NODE"), NodeUID: os.Getenv("SRE_CCP_NODE_UID"), Namespace: stub.namespace,
		Probe: probe, SMI: smi, ExpectedUUIDs: []string{uuid},
	}
	got, err := reader.CollectScopedNodeGPUObservation(context.Background(), podReader, cfg)
	if stub.calls.Load() != 1 {
		t.Fatal("expected exactly one fixture PodResources List")
	}
	if os.Getenv("SRE_CCP_EXPECT_CONFLICT") == "1" {
		code, _ := gpuobservation.PublicFailure(err)
		if err == nil || code != string(gpuobservation.FailureConflict) || !reflect.DeepEqual(got, gpuobservation.ScopedNodeGPUObservation{}) {
			t.Fatalf("revision drift was not rejected without partial observation: %s", code)
		}
		t.Logf("GPU_IDENTITY_CONFLICT: no partial observation; PodResources mode=%s", mode)
		return
	}
	if err != nil {
		code, _ := gpuobservation.PublicFailure(err)
		t.Fatal(code)
	}
	if len(got.References.Pods) != 1 || len(got.References.Snapshot.PluginAssignments) != 1 || len(got.References.Snapshot.ClaimReferences) != 1 {
		t.Fatal("scope/reference mismatch")
	}
	raw, err := json.MarshalIndent(map[string]any{
		"schema":      "ccp.scoped-node-gpu-observation.v1",
		"build":       "compute-control-panel controller-api-fixture (commit " + os.Getenv("SRE_CCP_SHA") + ", built synthetic)",
		"observation": got, "api_node_pinned": true, "namespace_scoped": true,
		"local_host_attested": false, "signed": false, "capacity_authority": false,
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "foreign-") {
		t.Fatal("foreign namespace leaked")
	}
	if err := os.WriteFile(filepath.Join(dir, "wire.json"), append(raw, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
	t.Logf("production CCP TLS API reader and scoped collector completed; PodResources mode=%s; synthetic CPU sources only", mode)
}
