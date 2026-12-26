package main

import (
 "context"
 "crypto/tls"
 "crypto/x509"
 "errors"
 "flag"
 "fmt"
 "io"
 "net/http"
 "os"
 "strings"
 "time"
 "github.com/avaargsh/sre-agent/internal/observe"
)
func investigate(args []string,stdout,stderr io.Writer)int{
 flags:=flag.NewFlagSet("investigate",flag.ContinueOnError)
 flags.SetOutput(stderr)
 kube:=flags.String("kube-api","","Kubernetes API URL (HTTPS remote or loopback proxy)")
 prom:=flags.String("prometheus","","Prometheus URL (HTTPS remote or loopback port-forward)")
 namespace:=flags.String("namespace","","Kubernetes namespace")
 deployment:=flags.String("deployment","","Deployment name")
 incident:=flags.String("incident-id","","stable incident ID")
 summary:=flags.String("summary","","incident summary")
 severity:=flags.String("severity","sev2","incident severity")
 query:=flags.String("query","max(checkout_request_latency_seconds)","bounded instant-vector PromQL")
 outfile:=flags.String("out","","output bundle path (or - for stdout)")
 maxAge:=flags.Duration("max-metric-age",90*time.Second,"freshness budget")
 timeout:=flags.Duration("timeout",15*time.Second,"overall read budget")
 tokenPath:=flags.String("kube-token-file","","read-only Kubernetes bearer token file")
 caPath:=flags.String("ca-file","","optional CA PEM for HTTPS sources")
 if err:=flags.Parse(args);err!=nil{return 2}
 if len(flags.Args())>0||*kube==""||*prom==""||*namespace==""||*deployment==""||*incident==""||*summary==""||*outfile==""||*timeout<=0||*timeout>60*time.Second||*maxAge<=0||*maxAge>10*time.Minute{
   fmt.Fprintln(stderr,"invalid investigate arguments; require --kube-api --prometheus --namespace --deployment --incident-id --summary --out and bounded timeouts")
   return 2
 }
 // Fast-path only: a competing process may publish after this check.
 // The create-only publisher below is the authoritative collision guard.
 if *outfile!="-" {
  if _,err:=os.Lstat(*outfile);err==nil{
   fmt.Fprintln(stderr,"cannot overwrite an existing evidence artifact")
   return 1
  }else if !os.IsNotExist(err){
   fmt.Fprintln(stderr,"cannot inspect evidence output")
   return 1
  }
 }
 token,hc,err:=sourceAccess(*tokenPath,*caPath,*timeout)
 if err!=nil{fmt.Fprintln(stderr,err);return 2}
 ctx,cancel:=context.WithTimeout(context.Background(),*timeout)
 defer cancel()
 raw,err:=observe.Collect(ctx,observe.Config{KubernetesURL:*kube,PrometheusURL:*prom,Namespace:*namespace,
  Deployment:*deployment,IncidentID:*incident,Summary:*summary,Severity:*severity,LatencyQuery:*query,
  KubernetesBearerToken:token,MaxMetricAge:*maxAge,Client:hc})
 if err!=nil{
  if errors.Is(err,observe.ErrUnknown){fmt.Fprintln(stderr,"UNKNOWN:",err);return 3}
  fmt.Fprintln(stderr,err);return 1
 }
 raw=append(raw,'\n')
 if *outfile=="-"{if _,err:=stdout.Write(raw);err!=nil{fmt.Fprintln(stderr,err);return 1};return 0}
 if err:=publishAlertPlan(*outfile,raw);err!=nil{
  fmt.Fprintln(stderr,"cannot publish new evidence file:",err)
  return 1
 }
 fmt.Fprintln(stdout,*outfile)
 return 0
}


// sourceAccess is shared by both read-only alert investigation rounds.
// The caller supplies independent endpoint and credential paths.
func sourceAccess(tokenPath,caPath string,timeout time.Duration)(string,*http.Client,error){
 token:=""
 if tokenPath!=""{
  b,err:=boundedCredentialFile(tokenPath,64*1024)
  if err!=nil{return "",nil,fmt.Errorf("cannot read Kubernetes token file")}
  token=strings.TrimSpace(string(b))
  if token==""{return "",nil,fmt.Errorf("Kubernetes token file is empty")}
 }
 var hc *http.Client
 if caPath!=""{
  pem,err:=boundedCredentialFile(caPath,1024*1024)
  if err!=nil{return "",nil,fmt.Errorf("cannot read CA file")}
  roots,err:=x509.SystemCertPool()
  if err!=nil{return "",nil,fmt.Errorf("cannot read trust store")}
  if !roots.AppendCertsFromPEM(pem){return "",nil,fmt.Errorf("CA file contains no valid certificates")}
  hc=&http.Client{Timeout:timeout,Transport:&http.Transport{TLSClientConfig:&tls.Config{RootCAs:roots,MinVersion:tls.VersionTLS12}}}
 }
 return token,hc,nil
}
