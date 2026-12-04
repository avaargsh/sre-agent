package dnswire

import (
	"encoding/binary"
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
	out = append(out, 0, 0, 1, 0, 1)
	return out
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
