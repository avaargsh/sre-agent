// Package dnswire validates bounded DNS response packets used as diagnostic evidence.
package dnswire

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sort"
	"strings"
)

const MaxPacketBytes = 4096
const maxRecords = 64
const maxCNAMEHops = 16

// AnswerRecord preserves every Answer-section record's owner, type and class.
// Target is populated for IN/CNAME records; Address is populated for IN/A records.
type AnswerRecord struct {
	Owner   string `json:"owner"`
	Type    uint16 `json:"type"`
	Class   uint16 `json:"class"`
	Target  string `json:"target,omitempty"`
	Address string `json:"address,omitempty"`
}

type Response struct {
	ID            uint16
	RCode         uint8
	QuestionName  string
	QuestionType  uint16
	AnswerCount   int
	AnswerRecords []AnswerRecord
	CNAMEChain    []string
	Answers       []string
}

// ParseResponse validates the transaction, question and complete bounded DNS
// packet. It preserves Answer-section metadata and follows only an unambiguous
// CNAME chain rooted at the pinned question; it never infers upstream causality.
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

	out.AnswerCount = an
	out.AnswerRecords = make([]AnswerRecord, 0, an)
	out.CNAMEChain = make([]string, 0, 4)
	out.Answers = make([]string, 0, an)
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
		rdataStart := offset
		rdataEnd := rdataStart + rdlen
		if rdataEnd > len(raw) {
			return out, errors.New("truncated DNS answer data")
		}
		record := AnswerRecord{Owner: owner, Type: typ, Class: rrclass}
		if rrclass == 1 {
			switch typ {
			case 1: // A
				if rdlen != 4 {
					return out, errors.New("invalid IPv4 DNS answer length")
				}
				record.Address = net.IP(raw[rdataStart:rdataEnd]).String()
			case 5: // CNAME
				target, consumed, err := decodeName(raw, rdataStart)
				if err != nil {
					return out, fmt.Errorf("invalid CNAME target: %w", err)
				}
				if consumed != rdataEnd {
					return out, errors.New("CNAME target length disagrees with RDATA")
				}
				record.Target = target
			}
		}
		out.AnswerRecords = append(out.AnswerRecords, record)
		offset = rdataEnd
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

	// Build one unambiguous CNAME graph rooted at the queried name.
	cnameTargets := make(map[string]string)
	for _, record := range out.AnswerRecords {
		if record.Class != 1 || record.Type != 5 {
			continue
		}
		if previous, ok := cnameTargets[record.Owner]; ok && previous != record.Target {
			return out, errors.New("conflicting CNAME targets for one owner")
		}
		cnameTargets[record.Owner] = record.Target
	}
	current := name
	visited := map[string]bool{name: true}
	for hops := 0; hops < maxCNAMEHops; hops++ {
		target, ok := cnameTargets[current]
		if !ok {
			break
		}
		if visited[target] {
			return out, errors.New("CNAME chain contains a loop")
		}
		visited[target] = true
		out.CNAMEChain = append(out.CNAMEChain, target)
		current = target
	}
	if _, ok := cnameTargets[current]; ok {
		return out, errors.New("CNAME chain exceeds hop limit")
	}
	// Keep all raw RR metadata, but expose A addresses as the same
	// sorted, unique projection used by the Python probe and getaddrinfo.
	seenAddresses := make(map[string]bool)
	for _, record := range out.AnswerRecords {
		if record.Class != 1 {
			continue
		}
		switch record.Type {
		case 1:
			if record.Owner != current {
				return out, errors.New("A answer owner is outside the pinned CNAME chain")
			}
			if _, isAlias := cnameTargets[record.Owner]; isAlias {
				return out, errors.New("CNAME owner also carries an A answer")
			}
			if !seenAddresses[record.Address] {
				seenAddresses[record.Address] = true
				out.Answers = append(out.Answers, record.Address)
			}
		case 5:
			if !visited[record.Owner] {
				return out, errors.New("CNAME answer owner is outside the pinned query chain")
			}
		}
	}
	sort.Strings(out.Answers)
	// NXDOMAIN/SERVFAIL may include a CNAME explaining which canonical target
	// failed, but cannot simultaneously return an A RR for the requested chain.
	if out.RCode != 0 && len(out.Answers) > 0 {
		return out, errors.New("DNS error RCODE carries a contradictory A answer")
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
