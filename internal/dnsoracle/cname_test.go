package dnsoracle

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/avaargsh/sre-agent/internal/dnswire"
)

func cnameTestName(name string) []byte {
	var out []byte
	for _, label := range strings.Split(name, ".") {
		out = append(out, byte(len(label)))
		out = append(out, []byte(label)...)
	}
	return append(out, 0)
}

func cnameTestRR(packet, owner []byte, typ, class uint16, data []byte) []byte {
	packet = append(packet, owner...)
	header := make([]byte, 10)
	binary.BigEndian.PutUint16(header[0:2], typ)
	binary.BigEndian.PutUint16(header[2:4], class)
	binary.BigEndian.PutUint32(header[4:8], 5)
	binary.BigEndian.PutUint16(header[8:10], uint16(len(data)))
	packet = append(packet, header...)
	return append(packet, data...)
}

func cnameTestPacket(name, target string, includeA bool) []byte {
	packet := dnsAnswerPacket(0x1234, name, 0)
	count := uint16(1)
	if includeA { count = 2 }
	binary.BigEndian.PutUint16(packet[6:8], count)
	packet = cnameTestRR(packet, []byte{0xc0, 0x0c}, 5, 1, cnameTestName(target))
	if includeA {
		packet = cnameTestRR(packet, cnameTestName(target), 1, 1, []byte{10, 96, 0, 88})
	}
	return packet
}

func cnameTestObservation(t *testing.T, name string, packet []byte) *DNSWireObservation {
	t.Helper()
	parsed, err := dnswire.ParseResponse(packet, 0x1234, name)
	if err != nil { t.Fatal(err) }
	sum := sha256.Sum256(packet)
	return &DNSWireObservation{
		SchemaVersion: "sre.dns-wire/v1",
		Server: "10.96.0.10",
		ServerPort: 53,
		QueryID: 0x1234,
		QueryName: name,
		QueryType: "A",
		RCode: int(parsed.RCode),
		AnswerAddresses: parsed.Answers,
		AnswerMetadataVersion: "dns-answer/v1",
		AnswerCount: parsed.AnswerCount,
		AnswerRecords: parsed.AnswerRecords,
		CNAMEChain: parsed.CNAMEChain,
		ResponseSHA256: hex.EncodeToString(sum[:]),
		ResponseBase64: base64.StdEncoding.EncodeToString(packet),
	}
}

func TestDNSWireClassifiesCNAMEOnlySeparatelyFromNODATA(t *testing.T) {
	const name = "checkout-api.golden-demo.svc.cluster.local"
	target := "checkout-origin.golden-demo.svc.cluster.local"
	for _, tc := range []struct { name, want string; packet []byte }{
		{name: "nodata", want: "DNS_NODATA_WITH_IP_REACHABLE", packet: dnsAnswerPacket(0x1234, name, 0)},
		{name: "cname-only", want: "DNS_CNAME_ONLY_WITH_IP_REACHABLE", packet: cnameTestPacket(name, target, false)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := Probe{
				SchemaVersion: "sre.dns-probe/v1",
				Host: name,
				ServiceIP: "10.96.0.88",
				Resolver: "nameserver 10.96.0.10\n",
				DNSOK: false,
				DNSError: "name resolution failed",
				NameHTTPStatus: 0,
				DirectHTTPStatus: 200,
				DNSWire: cnameTestObservation(t, name, tc.packet),
			}
			raw, err := json.Marshal(p)
			if err != nil { t.Fatal(err) }
			got, err := Diagnose(raw)
			if err != nil { t.Fatal(err) }
			if got.Classification != tc.want {
				t.Fatalf("got %q, want %q", got.Classification, tc.want)
			}
		})
	}
}

func TestDNSWireAnswerMetadataMustMatchRawPacket(t *testing.T) {
	const name = "checkout-api.golden-demo.svc.cluster.local"
	target := "checkout-origin.golden-demo.svc.cluster.local"
	for field, edit := range map[string]func(*DNSWireObservation){
		"answer-count": func(w *DNSWireObservation) { w.AnswerCount++ },
		"answer-type": func(w *DNSWireObservation) { w.AnswerRecords[0].Type = 28 },
		"cname-chain": func(w *DNSWireObservation) { w.CNAMEChain[0] = "forged.golden-demo.test" },
	} {
		t.Run(field, func(t *testing.T) {
			p := Probe{
				SchemaVersion: "sre.dns-probe/v1",
				Host: name,
				ServiceIP: "10.96.0.88",
				Resolver: "nameserver 10.96.0.10\n",
				DNSOK: false,
				DNSError: "name resolution failed",
				DirectHTTPStatus: 200,
				DNSWire: cnameTestObservation(t, name, cnameTestPacket(name, target, false)),
			}
			edit(p.DNSWire)
			raw, err := json.Marshal(p)
			if err != nil { t.Fatal(err) }
			if _, err := Diagnose(raw); err == nil {
				t.Fatal("accepted Answer-section metadata that disagrees with raw packet")
			}
		})
	}
}

func TestDNSWireAcceptsDuplicateARecordsWithUniqueResolverAddresses(t *testing.T) {
	const name = "checkout-api.golden-demo.svc.cluster.local"
	packet := dnsAnswerPacket(0x1234, name, 0)
	binary.BigEndian.PutUint16(packet[6:8], 2)
	for i := 0; i < 2; i++ {
		packet = cnameTestRR(packet, []byte{0xc0, 0x0c}, 1, 1, []byte{10, 96, 0, 88})
	}
	wire := cnameTestObservation(t, name, packet)
	// The Python producer and system resolver emit unique A addresses.
	wire.AnswerAddresses = []string{"10.96.0.88"}
	probe := Probe{
		SchemaVersion:    "sre.dns-probe/v1",
		Host:             name,
		ServiceIP:        "10.96.0.88",
		Resolver:         "nameserver 10.96.0.10\n",
		DNSOK:            true,
		DNSAddresses:     []string{"10.96.0.88"},
		NameHTTPStatus:   200,
		DirectHTTPStatus: 200,
		DNSWire:          wire,
	}
	raw, err := json.Marshal(probe)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Diagnose(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got.Classification != "HEALTHY_NAME_AND_IP" {
		t.Fatalf("unexpected classification: %s", got.Classification)
	}
}
