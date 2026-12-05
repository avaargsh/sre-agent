package dnswire

import (
	"encoding/binary"
	"fmt"
	"net"
	"testing"
)

func question(name string) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[2:4], 0x0100)
	binary.BigEndian.PutUint16(out[4:6], 1)
	for _, label := range splitLabels(name) {
		if label == "" || len(label) > 63 { panic("invalid test label") }
		out = append(out, byte(len(label)))
		out = append(out, []byte(label)...)
	}
	return append(out, 0, 0, 1, 0, 1)
}

func splitLabels(name string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(name); i++ {
		if i == len(name) || name[i] == '.' {
			out = append(out, name[start:i])
			start = i + 1
		}
	}
	return out
}

func response(id uint16, name string, rcode uint16, ip string) []byte {
	q := question(name)
	binary.BigEndian.PutUint16(q[0:2], id)
	binary.BigEndian.PutUint16(q[2:4], 0x8180|rcode)
	if ip != "" {
		binary.BigEndian.PutUint16(q[6:8], 1)
		parsed := net.ParseIP(ip).To4()
		q = append(q, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 5, 0, 4)
		q = append(q, parsed...)
	}
	return q
}

func TestParseAResponseAndErrorRCodes(t *testing.T) {
	for _, tc := range []struct {
		name string
		rcode uint16
		ip string
		wantCode uint8
		wantAnswers int
	}{
		{name:"answer",rcode:0,ip:"10.96.0.88",wantCode:0,wantAnswers:1},
		{name:"nxdomain",rcode:3,wantCode:3,wantAnswers:0},
		{name:"servfail",rcode:2,wantCode:2,wantAnswers:0},
	} {
		t.Run(tc.name,func(t *testing.T) {
			got,err:=ParseResponse(response(0x1234,"checkout.golden-demo.test",tc.rcode,tc.ip),0x1234,"checkout.golden-demo.test")
			if err!=nil { t.Fatal(err) }
			if got.RCode!=tc.wantCode||len(got.Answers)!=tc.wantAnswers { t.Fatalf("unexpected DNS response: %+v",got) }
		})
	}
}

func TestParseResponseRejectsWrongOrAmbiguousPacket(t *testing.T) {
	valid:=response(0x1234,"checkout.golden-demo.test",0,"10.96.0.88")
	cases:=map[string][]byte{
		"wrong-id":response(0x1235,"checkout.golden-demo.test",0,"10.96.0.88"),
		"wrong-question":response(0x1234,"other.golden-demo.test",0,"10.96.0.88"),
		"not-response":append([]byte(nil),valid...),
		"truncated":valid[:len(valid)-1],
		"trailing":append(append([]byte(nil),valid...),0),
		"compression-loop":[]byte{0x12,0x34,0x81,0x80,0,1,0,0,0,0,0,0,0xc0,0x0c,0,1,0,1},
	}
	binary.BigEndian.PutUint16(cases["not-response"][2:4],0x0100)
	for name,raw:=range cases {
		t.Run(name,func(t *testing.T) {
			if _,err:=ParseResponse(raw,0x1234,"checkout.golden-demo.test");err==nil { t.Fatal("accepted invalid DNS packet") }
		})
	}
}

func TestParseResponseRejectsARecordForDifferentOwner(t *testing.T) {
	packet := question("checkout.golden-demo.test")
	binary.BigEndian.PutUint16(packet[0:2], 0x1234)
	binary.BigEndian.PutUint16(packet[2:4], 0x8180)
	binary.BigEndian.PutUint16(packet[6:8], 1)
	packet = append(packet, 5, 'o', 't', 'h', 'e', 'r', 0, 1, 0, 1, 0, 0, 0, 5, 0, 4, 10, 96, 0, 88)
	if _, err := ParseResponse(packet, 0x1234, "checkout.golden-demo.test"); err == nil {
		t.Fatal("accepted an A record owned by a different DNS name")
	}
}

func encodeTestName(name string) []byte {
	var out []byte
	for _, label := range splitLabels(name) {
		out = append(out, byte(len(label)))
		out = append(out, []byte(label)...)
	}
	return append(out, 0)
}

func appendTestRR(packet, owner []byte, typ, class uint16, data []byte) []byte {
	packet = append(packet, owner...)
	header := make([]byte, 10)
	binary.BigEndian.PutUint16(header[0:2], typ)
	binary.BigEndian.PutUint16(header[2:4], class)
	binary.BigEndian.PutUint32(header[4:8], 5)
	binary.BigEndian.PutUint16(header[8:10], uint16(len(data)))
	packet = append(packet, header...)
	return append(packet, data...)
}

func cnameResponse(id uint16, name, target string, includeA bool) []byte {
	packet := question(name)
	binary.BigEndian.PutUint16(packet[0:2], id)
	binary.BigEndian.PutUint16(packet[2:4], 0x8180)
	answerCount := uint16(1)
	if includeA { answerCount = 2 }
	binary.BigEndian.PutUint16(packet[6:8], answerCount)
	packet = appendTestRR(packet, []byte{0xc0, 0x0c}, 5, 1, encodeTestName(target))
	if includeA {
		packet = appendTestRR(packet, encodeTestName(target), 1, 1, []byte{10, 96, 0, 88})
	}
	return packet
}

func TestParseResponsePreservesCNAMEOnlyAndCNAMEToAChain(t *testing.T) {
	const name = "checkout.golden-demo.test"
	const target = "checkout-origin.golden-demo.test"
	for _, tc := range []struct {
		name string
		includeA bool
		wantAnswers int
	}{
		{name: "cname-only", includeA: false, wantAnswers: 0},
		{name: "cname-to-a", includeA: true, wantAnswers: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseResponse(cnameResponse(0x1234, name, target, tc.includeA), 0x1234, name)
			if err != nil { t.Fatal(err) }
			wantCount := 1
			if tc.includeA { wantCount = 2 }
			if got.AnswerCount != wantCount || len(got.AnswerRecords) != got.AnswerCount {
				t.Fatalf("Answer-section metadata lost: %+v", got)
			}
			if len(got.CNAMEChain) != 1 || got.CNAMEChain[0] != target {
				t.Fatalf("CNAME chain not preserved: %+v", got.CNAMEChain)
			}
			if len(got.Answers) != tc.wantAnswers {
				t.Fatalf("unexpected terminal A answers: %+v", got.Answers)
			}
			if got.AnswerRecords[0].Type != 5 || got.AnswerRecords[0].Target != target {
				t.Fatalf("CNAME RR metadata not preserved: %+v", got.AnswerRecords[0])
			}
		})
	}
}

func TestParseResponseRejectsCNAMECyclesAndErrorRCODEWithAAnswer(t *testing.T) {
	const name = "checkout.golden-demo.test"
	const target = "checkout-origin.golden-demo.test"
	cycle := question(name)
	binary.BigEndian.PutUint16(cycle[0:2], 0x1234)
	binary.BigEndian.PutUint16(cycle[2:4], 0x8180)
	binary.BigEndian.PutUint16(cycle[6:8], 2)
	cycle = appendTestRR(cycle, []byte{0xc0, 0x0c}, 5, 1, encodeTestName(target))
	cycle = appendTestRR(cycle, encodeTestName(target), 5, 1, encodeTestName(name))
	if _, err := ParseResponse(cycle, 0x1234, name); err == nil {
		t.Fatal("accepted a cyclic CNAME chain")
	}
	for _, rcode := range []uint16{2, 3} {
		t.Run(fmt.Sprintf("rcode-%d", rcode), func(t *testing.T) {
			packet := response(0x1234, name, rcode, "10.96.0.88")
			if _, err := ParseResponse(packet, 0x1234, name); err == nil {
				t.Fatalf("accepted RCODE %d with an A answer", rcode)
			}
		})
	}
}

func TestParseResponseNormalizesAAddressesWithoutDiscardingRecords(t *testing.T) {
	const name = "checkout.golden-demo.test"
	packet := response(0x1234, name, 0, "10.96.0.88")
	binary.BigEndian.PutUint16(packet[6:8], 3)
	packet = appendTestRR(packet, []byte{0xc0, 0x0c}, 1, 1, []byte{10, 96, 0, 7})
	packet = appendTestRR(packet, []byte{0xc0, 0x0c}, 1, 1, []byte{10, 96, 0, 88})
	got, err := ParseResponse(packet, 0x1234, name)
	if err != nil {
		t.Fatal(err)
	}
	if got.AnswerCount != 3 || len(got.AnswerRecords) != 3 || got.AnswerRecords[0] != got.AnswerRecords[2] {
		t.Fatalf("raw RR inventory lost: %+v", got)
	}
	if len(got.Answers) != 2 || got.Answers[0] != "10.96.0.7" || got.Answers[1] != "10.96.0.88" {
		t.Fatalf("noncanonical A-address projection: %v", got.Answers)
	}
}

func TestParseResponseCNAMEConflictsAndHopLimit(t *testing.T) {
	const name = "checkout.golden-demo.test"
	chain := func(hops int) []byte {
		packet := response(0x1234, name, 0, "")
		binary.BigEndian.PutUint16(packet[6:8], uint16(hops))
		owner := name
		for i := 1; i <= hops; i++ {
			target := fmt.Sprintf("hop-%d.test", i)
			packet = appendTestRR(packet, encodeTestName(owner), 5, 1, encodeTestName(target))
			owner = target
		}
		return packet
	}
	got, err := ParseResponse(chain(16), 0x1234, name)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.CNAMEChain) != 16 || got.CNAMEChain[15] != "hop-16.test" {
		t.Fatalf("unexpected boundary chain: %v", got.CNAMEChain)
	}
	if _, err := ParseResponse(chain(17), 0x1234, name); err == nil {
		t.Fatal("accepted CNAME chain beyond the hop limit")
	}
	conflict := cnameResponse(0x1234, name, "one.test", false)
	binary.BigEndian.PutUint16(conflict[6:8], 2)
	conflict = appendTestRR(conflict, []byte{0xc0, 0x0c}, 5, 1, encodeTestName("two.test"))
	if _, err := ParseResponse(conflict, 0x1234, name); err == nil {
		t.Fatal("accepted conflicting CNAME targets")
	}
	unrelated := cnameResponse(0x1234, name, "one.test", false)
	binary.BigEndian.PutUint16(unrelated[6:8], 2)
	unrelated = appendTestRR(unrelated, encodeTestName("other.test"), 5, 1, encodeTestName("two.test"))
	if _, err := ParseResponse(unrelated, 0x1234, name); err == nil {
		t.Fatal("accepted unrelated CNAME owner")
	}
}
