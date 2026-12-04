package dnsoracle

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"reflect"
	"sort"
	"strings"

	"github.com/avaargsh/sre-agent/internal/dnswire"
)

type DNSWireObservation struct {
	SchemaVersion string `json:"schema_version"`
	Server string `json:"server"`
	ServerPort int `json:"server_port"`
	QueryID int `json:"query_id"`
	QueryName string `json:"query_name"`
	QueryType string `json:"query_type"`
	RCode int `json:"rcode"`
	AnswerAddresses []string `json:"answer_addresses"`
	AnswerMetadataVersion string `json:"answer_metadata_version,omitempty"`
	AnswerCount int `json:"answer_count,omitempty"`
	AnswerRecords []dnswire.AnswerRecord `json:"answer_records,omitempty"`
	CNAMEChain []string `json:"cname_chain,omitempty"`
	ResponseSHA256 string `json:"response_sha256"`
	ResponseBase64 string `json:"response_base64"`
	Error string `json:"error"`
	TransportErrorKind string `json:"transport_error_kind,omitempty"`
}

func firstNameserver(resolver string) string {
	scanner := bufio.NewScanner(strings.NewReader(resolver))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 2 && fields[0] == "nameserver" {
			return fields[1]
		}
	}
	return ""
}

func validateDNSWire(p Probe) error {
	w := p.DNSWire
	if w == nil {
		return nil // Historical v1 probe records remain replayable.
	}
	if w.SchemaVersion != "sre.dns-wire/v1" || net.ParseIP(w.Server) == nil ||
		w.Server != firstNameserver(p.Resolver) || w.ServerPort != 53 || w.QueryID < 0 || w.QueryID > 65535 ||
		w.QueryName != p.Host || w.QueryType != "A" || len(w.Error) > 512 ||
		len(w.AnswerAddresses) > 32 {
		return errors.New("invalid or unbound DNS wire observation")
	}
	if w.AnswerMetadataVersion != "" && w.AnswerMetadataVersion != "dns-answer/v1" {
		return errors.New("unknown DNS Answer-section metadata version")
	}
	if w.AnswerMetadataVersion == "" && (w.AnswerCount != 0 || len(w.AnswerRecords) != 0 || len(w.CNAMEChain) != 0) {
		return errors.New("partial DNS Answer-section metadata")
	}
	if w.ResponseBase64 == "" {
		if w.RCode != -1 || w.ResponseSHA256 != "" || len(w.AnswerAddresses) != 0 || w.Error == "" {
			return errors.New("incomplete DNS transport failure evidence")
		}
		switch w.TransportErrorKind {
		case "", "timeout", "connection_refused", "transport_error":
			// Empty is retained for historical v1 evidence.
		default:
			return errors.New("unknown DNS transport failure kind")
		}
		if p.DNSOK {
			return errors.New("wire transport failure contradicts successful resolver lookup")
		}
		return nil
	}
	if w.TransportErrorKind != "" {
		return errors.New("DNS transport failure kind accompanies a DNS response")
	}
	if w.Error != "" || w.RCode < 0 || w.RCode > 15 ||
		len(w.ResponseSHA256) != 64 || w.ResponseSHA256 != strings.ToLower(w.ResponseSHA256) {
		return errors.New("invalid DNS response metadata")
	}
	if _, err := hex.DecodeString(w.ResponseSHA256); err != nil {
		return err
	}
	if len(w.ResponseBase64) > base64.StdEncoding.EncodedLen(dnswire.MaxPacketBytes) {
		return errors.New("oversized DNS wire response")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(w.ResponseBase64)
	if err != nil || len(raw) == 0 || len(raw) > dnswire.MaxPacketBytes {
		return errors.New("invalid DNS wire response bytes")
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != w.ResponseSHA256 {
		return errors.New("DNS response SHA-256 mismatch")
	}
	parsed, err := dnswire.ParseResponse(raw, uint16(w.QueryID), p.Host)
	if err != nil {
		return fmt.Errorf("invalid DNS response packet: %w", err)
	}
	if int(parsed.RCode) != w.RCode || !sameStrings(parsed.Answers, w.AnswerAddresses) {
		return errors.New("DNS response RCODE or A answers disagree with raw packet")
	}
	if w.AnswerMetadataVersion == "dns-answer/v1" &&
		(w.AnswerCount != parsed.AnswerCount ||
			!reflect.DeepEqual(w.AnswerRecords, parsed.AnswerRecords) ||
			!reflect.DeepEqual(w.CNAMEChain, parsed.CNAMEChain)) {
		return errors.New("DNS Answer-section metadata disagrees with raw packet")
	}
	switch w.RCode {
	case 0:
		if len(w.AnswerAddresses) == 0 && p.DNSOK {
			if len(parsed.CNAMEChain) == 0 || len(p.DNSAddresses) == 0 || p.DNSError != "" {
				return errors.New("NOERROR without an A answer contradicts successful resolver lookup")
			}
		}
		if len(w.AnswerAddresses) > 0 && (!p.DNSOK || !sameStrings(w.AnswerAddresses, p.DNSAddresses)) {
			return errors.New("wire A answers disagree with resolver lookup")
		}
	case 3:
		if p.DNSOK || len(p.DNSAddresses) != 0 || p.DNSError == "" || p.NameHTTPStatus != 0 {
			return errors.New("NXDOMAIN contradicts resolver or name HTTP result")
		}
	default:
		if p.DNSOK || len(p.DNSAddresses) != 0 || p.DNSError == "" || p.NameHTTPStatus != 0 {
			return errors.New("DNS error RCODE contradicts resolver or name HTTP result")
		}
	}
	return nil
}

func sameStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	aa := append([]string(nil), a...)
	bb := append([]string(nil), b...)
	sort.Strings(aa)
	sort.Strings(bb)
	for i := range aa {
		if aa[i] != bb[i] {
			return false
		}
	}
	return true
}
