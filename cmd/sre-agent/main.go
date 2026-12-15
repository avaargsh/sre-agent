// sre-agent is a Go-native entrypoint. The initial command checks frozen
// evidence only; it never contacts or mutates a cluster.
// The plan-alert entrypoint creates only an untrusted scoped read-only proposal;
// it does not authenticate Alertmanager origin or grant an execution permit.
package main

import (
 "encoding/json"
 "flag"
 "fmt"
 "io"
 "os"

 "github.com/avaargsh/sre-agent/internal/evidence"
)

func run(args []string, stdout, stderr io.Writer) int {
 if len(args) == 0 {
  fmt.Fprintln(stderr, "usage: sre-agent verify-bundle|plan-alert|investigate-alert|verify-alert-evidence|followup-alert-readiness|verify-alert-readiness-followup|followup-alert-ownership|verify-alert-ownership-followup|followup-alert-service|verify-alert-service-topology|investigate|verify-sli|collect-changes|review-rca|capture-topology|verify-topology|capture-pod|capture-service-endpoints|replay-service-endpoints|replay-pod|verify-pod-report|capture-events|replay-events|verify-events-report|diagnose-service|evaluate-oracle|diagnose-endpoints|evaluate-endpoints|diagnose-dns|evaluate-dns|evaluate-networkpolicy|index-evidence|sign-evidence|verify-evidence|verify-evidence-authorized|record-release-lab|read-release-lab [options]")
  return 2
 }
 if args[0] == "plan-alert" { return planAlert(args[1:], stdout, stderr) }
 if args[0] == "investigate-alert" { return investigateAlert(args[1:], stdout, stderr) }
 if args[0] == "verify-alert-evidence" { return verifyAlertEvidence(args[1:], stdout, stderr) }
 if args[0] == "followup-alert-readiness" { return readinessFollowup(args[1:], false, stdout, stderr) }
 if args[0] == "verify-alert-readiness-followup" { return readinessFollowup(args[1:], true, stdout, stderr) }
 if args[0] == "followup-alert-ownership" { return ownershipFollowup(args[1:], false, stdout, stderr) }
 if args[0] == "verify-alert-ownership-followup" { return ownershipFollowup(args[1:], true, stdout, stderr) }
 if args[0] == "followup-alert-service" { return serviceTopologyFollowup(args[1:], false, stdout, stderr) }
 if args[0] == "verify-alert-service-topology" { return serviceTopologyFollowup(args[1:], true, stdout, stderr) }
 if args[0] == "investigate" { return investigate(args[1:], stdout, stderr) }
 if args[0] == "verify-sli" { return verifySLI(args[1:], stdout, stderr) }
 if args[0] == "collect-changes" { return collectChanges(args[1:], stdout, stderr) }
 if args[0] == "review-rca" { return reviewRCA(args[1:], stdout, stderr) }
 if args[0] == "capture-service-endpoints" { return captureServiceEndpoints(args[1:], stdout, stderr) }
 if args[0] == "replay-service-endpoints" { return replayServiceEndpoints(args[1:], stdout, stderr) }
 if args[0] == "capture-pod" { return capturePod(args[1:], stdout, stderr) }
 if args[0] == "capture-topology" { return captureTopology(args[1:], stdout, stderr) }
 if args[0] == "verify-topology" { return verifyTopology(args[1:], os.Stdin, stdout, stderr) }
 if args[0] == "replay-pod" { return replayPod(args[1:], os.Stdin, stdout, stderr) }
 if args[0] == "capture-events" { return captureEvents(args[1:], stdout, stderr) }
 if args[0] == "replay-events" { return replayEvents(args[1:], os.Stdin, stdout, stderr) }
 if args[0] == "verify-events-report" { return verifyEventsReport(args[1:], os.Stdin, stdout, stderr) }
 if args[0] == "verify-pod-report" { return verifyPodReport(args[1:], os.Stdin, stdout, stderr) }
 if args[0] == "diagnose-service" { return diagnoseService(args[1:], stdout, stderr) }
 if args[0] == "evaluate-oracle" { return evaluateOracle(args[1:], stdout, stderr) }
 if args[0] == "diagnose-endpoints" { return diagnoseEndpoints(args[1:], stdout, stderr) }
 if args[0] == "evaluate-endpoints" { return evaluateEndpoints(args[1:], stdout, stderr) }
 if args[0] == "diagnose-dns" { return diagnoseDNS(args[1:], stdout, stderr) }
 if args[0] == "evaluate-dns" { return evaluateDNS(args[1:], stdout, stderr) }
 if args[0] == "evaluate-networkpolicy" { return evaluateNetworkPolicy(args[1:], stdout, stderr) }
 if args[0] == "index-evidence" { return indexEvidence(args[1:], stdout, stderr) }
 if args[0] == "sign-evidence" { return signEvidence(args[1:], stdout, stderr) }
 if args[0] == "verify-evidence" { return verifyEvidence(args[1:], stdout, stderr) }
 if args[0] == "verify-evidence-authorized" { return verifyEvidenceAuthorized(args[1:], stdout, stderr) }
 if args[0] == "record-release-lab" { return recordReleaseLab(args[1:], stdout, stderr) }
 if args[0] == "read-release-lab" { return readReleaseLab(args[1:], stdout, stderr) }
 if args[0] != "verify-bundle" { fmt.Fprintln(stderr, "usage: sre-agent verify-bundle|plan-alert|investigate-alert|verify-alert-evidence|followup-alert-readiness|verify-alert-readiness-followup|followup-alert-ownership|verify-alert-ownership-followup|followup-alert-service|verify-alert-service-topology|investigate|verify-sli|collect-changes|review-rca|capture-topology|verify-topology|capture-pod|capture-service-endpoints|replay-service-endpoints|replay-pod|verify-pod-report|capture-events|replay-events|verify-events-report|diagnose-service|evaluate-oracle|diagnose-endpoints|evaluate-endpoints|diagnose-dns|evaluate-dns|evaluate-networkpolicy|index-evidence|sign-evidence|verify-evidence|verify-evidence-authorized|record-release-lab|read-release-lab [options]"); return 2 }
 flags := flag.NewFlagSet("verify-bundle", flag.ContinueOnError)
 flags.SetOutput(stderr)
 path := flags.String("file", "", "bundle JSON file (use - for stdin)")
 scenario := flags.Bool("scenario", false, "read bundle from benchmark scenario JSON")
 if err := flags.Parse(args[1:]); err != nil { return 2 }
 if *path == "" || len(flags.Args()) != 0 {
  fmt.Fprintln(stderr, "--file is required and no positional arguments are allowed")
  return 2
 }
 var reader io.Reader = os.Stdin
 if *path != "-" {
  file, err := os.Open(*path)
  if err != nil { fmt.Fprintln(stderr, err); return 1 }
  defer file.Close()
  reader = file
 }
 raw, err := io.ReadAll(io.LimitReader(reader, evidence.MaxBundleBytes+1))
 if err != nil { fmt.Fprintln(stderr, err); return 1 }
 var result evidence.Result
 if *scenario { result, err = evidence.VerifyScenario(raw) } else { result, err = evidence.Verify(raw) }
 if err != nil { fmt.Fprintln(stderr, "INVALID:", err); return 1 }
 if err := json.NewEncoder(stdout).Encode(result); err != nil { fmt.Fprintln(stderr, err); return 1 }
 return 0
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
