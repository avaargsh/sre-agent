package dnsoracle

import (
	"crypto/sha256"
	"strings"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func dnsAnswerPacket(id uint16, name string, rcode uint16) []byte {
	packet:=make([]byte,12)
	binary.BigEndian.PutUint16(packet[0:2],id)
	binary.BigEndian.PutUint16(packet[2:4],0x8180|rcode)
	binary.BigEndian.PutUint16(packet[4:6],1)
	for _,label:=range strings.Split(name,"."){packet=append(packet,byte(len(label)));packet=append(packet,[]byte(label)...)}
	packet=append(packet,0,0,1,0,1)
	return packet
}
func wireSnapshot(name string,rcode uint16)*DNSWireObservation{
	id:=0x1234
	raw:=dnsAnswerPacket(uint16(id),name,rcode)
	hash:=sha256.Sum256(raw)
	return &DNSWireObservation{SchemaVersion:"sre.dns-wire/v1",Server:"10.96.0.10",ServerPort:53,QueryID:id,
		QueryName:name,QueryType:"A",RCode:int(rcode),AnswerAddresses:[]string{},
		ResponseSHA256:hex.EncodeToString(hash[:]),ResponseBase64:base64.StdEncoding.EncodeToString(raw)}
}
func TestDNSWireNXDOMAINIsNotMislabelledAsResolverTimeout(t *testing.T){
	p:=Probe{SchemaVersion:"sre.dns-probe/v1",Host:"checkout-api.golden-demo.svc.cluster.local",
		ServiceIP:"10.96.0.88",Resolver:"nameserver 10.96.0.10\n",DNSOK:false,
		DNSError:"no such host",NameHTTPStatus:0,DirectHTTPStatus:200,
		DNSWire:wireSnapshot("checkout-api.golden-demo.svc.cluster.local",3)}
	raw,err:=json.Marshal(p);if err!=nil{t.Fatal(err)}
	got,err:=Diagnose(raw);if err!=nil{t.Fatal(err)}
	if got.Classification!="DNS_NXDOMAIN_WITH_IP_REACHABLE"{t.Fatalf("NXDOMAIN not distinguished: %+v",got)}
}
func TestDNSWireRejectsResponseHashAndResolverMismatch(t *testing.T){
	for name,edit:=range map[string]func(*Probe){
		"wrong-server":func(p *Probe){p.DNSWire.Server="10.96.0.11"},
		"wrong-server-port":func(p *Probe){p.DNSWire.ServerPort=5353},
		"wrong-response-hash":func(p *Probe){p.DNSWire.ResponseSHA256="0"+p.DNSWire.ResponseSHA256[1:]},
		"wrong-rcode":func(p *Probe){p.DNSWire.RCode=2},
		"wrong-answer":func(p *Probe){p.DNSWire.AnswerAddresses=[]string{"203.0.113.9"}},
		"wrong-question":func(p *Probe){p.DNSWire.QueryName="other.golden-demo.svc.cluster.local"},
	}{
		t.Run(name,func(t *testing.T){
			p:=Probe{SchemaVersion:"sre.dns-probe/v1",Host:"checkout-api.golden-demo.svc.cluster.local",
				ServiceIP:"10.96.0.88",Resolver:"nameserver 10.96.0.10\n",DNSOK:false,
				DNSError:"no such host",NameHTTPStatus:0,DirectHTTPStatus:200,
				DNSWire:wireSnapshot("checkout-api.golden-demo.svc.cluster.local",3)}
			edit(&p)
			raw,_:=json.Marshal(p)
			if _,err:=Diagnose(raw);err==nil{t.Fatal("accepted altered DNS wire evidence")}
		})
	}
}


func TestDNSWireLegacyTransportFailureRemainsGeneric(t *testing.T) {
	p := Probe{
		SchemaVersion: "sre.dns-probe/v1",
		Host: "checkout-api.golden-demo.svc.cluster.local",
		ServiceIP: "10.96.0.88",
		Resolver: "nameserver 10.96.0.10\n",
		DNSOK: false,
		DNSError: "connection refused",
		NameHTTPStatus: 0,
		DirectHTTPStatus: 200,
		DNSWire: &DNSWireObservation{
			SchemaVersion: "sre.dns-wire/v1",
			Server: "10.96.0.10",
			ServerPort: 53,
			QueryID: 7,
			QueryName: "checkout-api.golden-demo.svc.cluster.local",
			QueryType: "A",
			RCode: -1,
			AnswerAddresses: []string{},
			Error: "connection refused",
		},
	}
	raw, err := json.Marshal(p)
	if err != nil { t.Fatal(err) }
	got, err := Diagnose(raw)
	if err != nil { t.Fatal(err) }
	if got.Classification != "DNS_FAILURE_WITH_IP_REACHABLE" {
		t.Fatalf("legacy transport evidence must retain its generic classification: %+v", got)
	}
}

func TestDNSWireTransportFailuresHaveDistinctClassifications(t *testing.T) {
	cases := map[string]string{
		"timeout": "DNS_TIMEOUT_WITH_IP_REACHABLE",
		"connection_refused": "DNS_CONNECTION_REFUSED_WITH_IP_REACHABLE",
		"transport_error": "DNS_TRANSPORT_ERROR_WITH_IP_REACHABLE",
	}
	for kind, want := range cases {
		t.Run(kind, func(t *testing.T) {
			p := Probe{
				SchemaVersion: "sre.dns-probe/v1",
				Host: "checkout-api.golden-demo.svc.cluster.local",
				ServiceIP: "10.96.0.88",
				Resolver: "nameserver 10.96.0.10\n",
				DNSOK: false,
				DNSError: "resolver transport failed",
				NameHTTPStatus: 0,
				DirectHTTPStatus: 200,
				DNSWire: &DNSWireObservation{
					SchemaVersion: "sre.dns-wire/v1",
					Server: "10.96.0.10",
					ServerPort: 53,
					QueryID: 7,
					QueryName: "checkout-api.golden-demo.svc.cluster.local",
					QueryType: "A",
					RCode: -1,
					AnswerAddresses: []string{},
					Error: "resolver transport failed",
					TransportErrorKind: kind,
				},
			}
			raw, err := json.Marshal(p)
			if err != nil { t.Fatal(err) }
			got, err := Diagnose(raw)
			if err != nil { t.Fatal(err) }
			if got.Classification != want {
				t.Fatalf("kind %q: got %q, want %q", kind, got.Classification, want)
			}
		})
	}
}

func TestDNSWireRejectsUnknownTransportErrorKind(t *testing.T) {
	p := Probe{
		SchemaVersion: "sre.dns-probe/v1",
		Host: "checkout-api.golden-demo.svc.cluster.local",
		ServiceIP: "10.96.0.88",
		Resolver: "nameserver 10.96.0.10\n",
		DNSOK: false,
		DNSError: "resolver transport failed",
		NameHTTPStatus: 0,
		DirectHTTPStatus: 200,
		DNSWire: &DNSWireObservation{
			SchemaVersion: "sre.dns-wire/v1",
			Server: "10.96.0.10",
			ServerPort: 53,
			QueryID: 7,
			QueryName: "checkout-api.golden-demo.svc.cluster.local",
			QueryType: "A",
			RCode: -1,
			AnswerAddresses: []string{},
			Error: "resolver transport failed",
			TransportErrorKind: "not-a-real-kind",
		},
	}
	raw, err := json.Marshal(p)
	if err != nil { t.Fatal(err) }
	if _, err := Diagnose(raw); err == nil {
		t.Fatal("accepted unknown transport error kind")
	}
}
