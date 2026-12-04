// Package dnswire validates bounded DNS response packets used as diagnostic evidence.
package dnswire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

const MaxPacketBytes = 4096
const maxRecords = 64

type Response struct {
	ID           uint16
	RCode        uint8
	QuestionName string
	QuestionType uint16
	Answers      []string
}

// ParseResponse validates the transaction, question and complete bounded DNS
// packet. It reports only IN/A answers; it never infers an upstream root cause.
func ParseResponse(raw []byte, expectedID uint16, expectedName string) (Response, error) {
	var out Response
	if len(raw) < 12 || len(raw) > MaxPacketBytes {
		return out, errors.New("DNS response size outside bounds")
	}
	out.ID = binary.BigEndian.Uint16(raw[0:2])
	if out.ID != expectedID {
		return out, errors.New("DNS transaction ID mismatch")
	}
	flags := binary.BigEndian.Uint16(raw[2:4])
	if flags&0x8000 == 0 || flags&0x7800 != 0 || flags&0x0200 != 0 {
		return out, errors.New("DNS packet is not a complete standard response")
	}
	out.RCode = uint8(flags & 0x000f)
	qd := int(binary.BigEndian.Uint16(raw[4:6]))
	an := int(binary.BigEndian.Uint16(raw[6:8]))
	ns := int(binary.BigEndian.Uint16(raw[8:10]))
	ar := int(binary.BigEndian.Uint16(raw[10:12]))
	if qd != 1 || an+ns+ar > maxRecords {
		return out, errors.New("DNS question or record count outside bounds")
	}
	name, offset, err := decodeName(raw, 12)
	if err != nil {
		return out, err
	}
	if offset+4 > len(raw) {
		return out, errors.New("truncated DNS question")
	}
	out.QuestionName = name
	out.QuestionType = binary.BigEndian.Uint16(raw[offset : offset+2])
	class := binary.BigEndian.Uint16(raw[offset+2 : offset+4])
	offset += 4
	want := strings.TrimSuffix(strings.ToLower(expectedName), ".")
	if name != want || out.QuestionType != 1 || class != 1 {
		return out, errors.New("DNS question does not match pinned A/IN query")
	}
	for i := 0; i < an; i++ {
		owner, next, err := decodeName(raw, offset)
		if err != nil {
			return out, err
		}
		offset = next
		if offset+10 > len(raw) {
			return out, errors.New("truncated DNS answer header")
		}
		typ := binary.BigEndian.Uint16(raw[offset : offset+2])
		rrclass := binary.BigEndian.Uint16(raw[offset+2 : offset+4])
		rdlen := int(binary.BigEndian.Uint16(raw[offset+8 : offset+10]))
		offset += 10
		if offset+rdlen > len(raw) {
			return out, errors.New("truncated DNS answer data")
		}
		if typ == 1 && rrclass == 1 {
			if owner != name {
				return out, errors.New("A answer owner differs from pinned question")
			}
			if rdlen != 4 {
				return out, errors.New("invalid IPv4 DNS answer length")
			}
			out.Answers = append(out.Answers, net.IP(raw[offset:offset+rdlen]).String())
		}
		offset += rdlen
	}
	for i := 0; i < ns+ar; i++ {
		next, err := skipRecord(raw, offset)
		if err != nil {
			return out, err
		}
		offset = next
	}
	if offset != len(raw) {
		return out, fmt.Errorf("unexpected trailing DNS bytes: %d", len(raw)-offset)
	}
	return out, nil
}

func skipRecord(raw []byte, offset int) (int, error) {
	_, next, err := decodeName(raw, offset)
	if err != nil {
		return 0, err
	}
	if next+10 > len(raw) {
		return 0, errors.New("truncated DNS resource record")
	}
	length := int(binary.BigEndian.Uint16(raw[next+8 : next+10]))
	end := next + 10 + length
	if end > len(raw) {
		return 0, errors.New("truncated DNS resource data")
	}
	return end, nil
}

func decodeName(raw []byte, start int) (string, int, error) {
	if start < 0 || start >= len(raw) {
		return "", 0, errors.New("DNS name offset outside packet")
	}
	labels := make([]string, 0, 8)
	seen := map[int]struct{}{}
	position := start
	next := -1
	total := 0
	for steps := 0; steps < 128; steps++ {
		if position >= len(raw) {
			return "", 0, errors.New("truncated DNS name")
		}
		length := int(raw[position])
		if length&0xc0 == 0xc0 {
			if position+1 >= len(raw) {
				return "", 0, errors.New("truncated DNS compression pointer")
			}
			target := (length&0x3f)<<8 | int(raw[position+1])
			if target >= position || target >= len(raw) {
				return "", 0, errors.New("invalid DNS compression pointer")
			}
			if _, ok := seen[target]; ok {
				return "", 0, errors.New("DNS compression pointer loop")
			}
			seen[target] = struct{}{}
			if next < 0 {
				next = position + 2
			}
			position = target
			continue
		}
		if length&0xc0 != 0 {
			return "", 0, errors.New("reserved DNS label encoding")
		}
		position++
		if length == 0 {
			if next < 0 {
				next = position
			}
			return strings.ToLower(strings.Join(labels, ".")), next, nil
		}
		if length > 63 || position+length > len(raw) {
			return "", 0, errors.New("invalid or truncated DNS label")
		}
		total += length + 1
		if total > 253 {
			return "", 0, errors.New("DNS name exceeds maximum length")
		}
		labels = append(labels, string(raw[position:position+length]))
		position += length
	}
	return "", 0, errors.New("DNS compression depth exceeded")
}
