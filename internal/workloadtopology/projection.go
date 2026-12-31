package workloadtopology

import (
	"encoding/hex"
)

// ControllerReference is the minimal observed controller edge. It does not
// carry Pod configuration, annotations, or arbitrary non-controller owners.
type ControllerReference struct {
	APIVersion string `json:"api_version"`
	Kind       string `json:"kind"`
	Name       string `json:"name"`
	UID        string `json:"uid"`
}

type ChainProjection struct {
	Deployment           Source              `json:"deployment"`
	ReplicaSet           Source              `json:"replica_set"`
	Pod                  Source              `json:"pod"`
	ReplicaSetController ControllerReference `json:"replica_set_controller"`
	PodController        ControllerReference `json:"pod_controller"`
}

func reference(o owner) ControllerReference {
	return ControllerReference{o.version, o.kind, o.name, o.uid}
}

// Project first replays the stable observation, then exports only identities,
// source digest and controller edges. Raw snapshots may contain secrets and
// must not enter the alert evidence artifact.
func Project(t Target, obs Observation) (ChainProjection, error) {
	var out ChainProjection
	if len(obs.Snapshots) != 3 || len(obs.Report.Sources) != 3 {
		return out, errInvalid
	}
	pins := [3]string{obs.Snapshots[0].SHA256, obs.Snapshots[1].SHA256, obs.Snapshots[2].SHA256}
	if VerifyObservation(t, obs.Report.Sources[1].Name, pins, obs) != nil {
		return out, errInvalid
	}
	r, rm, err := inspect(obs.Snapshots[1], "apps/v1", "ReplicaSet")
	if err != nil {
		return out, err
	}
	p, pm, err := inspect(obs.Snapshots[2], "v1", "Pod")
	if err != nil {
		return out, err
	}
	ro, err := controller(rm)
	if err != nil {
		return out, err
	}
	po, err := controller(pm)
	if err != nil {
		return out, err
	}
	out = ChainProjection{obs.Report.Sources[0], r, p, reference(ro), reference(po)}
	return out, VerifyProjection(t, out)
}

// VerifyProjection establishes only the structure of redacted claims. Source
// digests cannot be recomputed without separately retained source snapshots.
func VerifyProjection(t Target, c ChainProjection) error {
	d, r, p := c.Deployment, c.ReplicaSet, c.Pod
	for i, s := range []Source{d, r, p} {
		hash, e := hex.DecodeString(s.SHA256)
		if e != nil || len(hash) != 32 || hex.EncodeToString(hash) != s.SHA256 ||
			s.Kind != []string{"Deployment", "ReplicaSet", "Pod"}[i] ||
			s.Namespace != t.Namespace || !validName(s.Name) || !identity(s.UID, 128) || !bounded(s.ResourceVersion, 256) {
			return errInvalid
		}
	}
	if len(t.Namespace) > 63 || !dnsLabel.MatchString(t.Namespace) ||
		d.Name != t.DeploymentName || d.UID != t.DeploymentUID || p.Name != t.PodName || p.UID != t.PodUID ||
		d.UID == r.UID || r.UID == p.UID || d.UID == p.UID ||
		c.ReplicaSetController != (ControllerReference{"apps/v1", "Deployment", d.Name, d.UID}) ||
		c.PodController != (ControllerReference{"apps/v1", "ReplicaSet", r.Name, r.UID}) {
		return errInvalid
	}
	return nil
}
