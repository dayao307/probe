// Package ioc 提供控制面威胁情报（IOC）导入、规范化、去重、元数据索引与数据面快照编码。
// Package ioc provides control-plane IOC import, normalization, deduplication,
// metadata indexing, and binary snapshot encoding for the C data plane.
package ioc

import (
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
)

// Kind 对应数据面 dp/detect/ioc_match/ioc.h 中的 enum ioc_kind。
// Kind mirrors enum ioc_kind in dp/detect/ioc_match/ioc.h.
type Kind uint8

const (
	KindIPv4         Kind = 0
	KindIPv6         Kind = 1
	KindDomain       Kind = 2
	KindDomainSuffix Kind = 3
	KindURL          Kind = 4
	KindFileMD5      Kind = 5
	KindFileSHA1     Kind = 6
	KindFileSHA256   Kind = 7
	KindTLSJA3       Kind = 8
	KindCertSHA1     Kind = 9
	KindCertSHA256   Kind = 10
)

const (
	// IDMax 与数据面 IOC_ID_MAX 一致（24 位无符号上限）。
	IDMax uint32 = 0x00ffffff
	// MaxDomainLen 与数据面 IOC_DOMAIN_MAX 一致。
	MaxDomainLen = 253
	// MaxURLLen 与数据面 IOC_URL_MAX 一致。
	MaxURLLen = 4096
	// MaxSampleErrors 单次导入保留的最大错误样例数，避免大文件导入内存膨胀。
	MaxSampleErrors = 64
	// KeyHeaderBytes 数据面文本键区每条记录的头部开销（1B kind + 2B length）。
	KeyHeaderBytes = 3
)

// String 返回 IOC 类型的规范名称。
func (k Kind) String() string {
	switch k {
	case KindIPv4:
		return "ipv4"
	case KindIPv6:
		return "ipv6"
	case KindDomain:
		return "domain"
	case KindDomainSuffix:
		return "domain_suffix"
	case KindURL:
		return "url"
	case KindFileMD5:
		return "file_md5"
	case KindFileSHA1:
		return "file_sha1"
	case KindFileSHA256:
		return "file_sha256"
	case KindTLSJA3:
		return "tls_ja3"
	case KindCertSHA1:
		return "cert_sha1"
	case KindCertSHA256:
		return "cert_sha256"
	default:
		return fmt.Sprintf("unknown(%d)", uint8(k))
	}
}

// IsIP 判断是否为 IPv4 或 IPv6 前缀类型。
func (k Kind) IsIP() bool {
	return k == KindIPv4 || k == KindIPv6
}

// ParseKind 将常见的外部类型别名解析为规范 Kind。
func ParseKind(raw string) (Kind, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "-", "_")
	switch s {
	case "ip", "ipv4", "ipv4_addr", "ipv4_cidr", "ip4":
		return KindIPv4, nil
	case "ipv6", "ipv6_addr", "ipv6_cidr", "ip6":
		return KindIPv6, nil
	case "domain", "domain_name", "fqdn", "hostname":
		return KindDomain, nil
	case "domain_suffix", "suffix", "wildcard_domain":
		return KindDomainSuffix, nil
	case "url", "uri":
		return KindURL, nil
	case "md5", "file_md5", "hash_md5":
		return KindFileMD5, nil
	case "sha1", "sha_1", "file_sha1", "hash_sha1":
		return KindFileSHA1, nil
	case "sha256", "sha_256", "file_sha256", "hash_sha256":
		return KindFileSHA256, nil
	case "ja3", "tls_ja3":
		return KindTLSJA3, nil
	case "cert_sha1", "x509_sha1", "ssl_sha1":
		return KindCertSHA1, nil
	case "cert_sha256", "x509_sha256", "ssl_sha256":
		return KindCertSHA256, nil
	default:
		return 0, fmt.Errorf("unsupported ioc kind %q", raw)
	}
}

// Metadata 对应 DP-IOC-04 要求的告警富化元数据。
// Metadata holds alert enrichment fields required by DP-IOC-04.
type Metadata struct {
	ID         uint32   `json:"id"`
	Source     string   `json:"source,omitempty"`
	Confidence uint8    `json:"confidence"`
	ThreatType string   `json:"threat_type,omitempty"`
	Family     string   `json:"family,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	ExternalID string   `json:"external_id,omitempty"`
	ValidFrom  string   `json:"valid_from,omitempty"`
	ValidUntil string   `json:"valid_until,omitempty"`
}

// Record 表示一条已规范化的 IOC 记录。
// Record represents a normalized IOC entry ready for data-plane encoding.
type Record struct {
	Kind      Kind
	Depth     uint8
	Key       []byte
	Canonical string
	Meta      Metadata
}

// Limits 对应数据面 struct ioc_limits，用于整表预分配。
// Limits mirrors struct ioc_limits in dp/detect/ioc_match/ioc.h.
type Limits struct {
	IPv4Rules uint32
	IPv4Tbl8  uint32
	IPv6Rules uint32
	IPv6Tbl8  uint32
	TextRules uint32
	TextBytes uint32
}

// ImportError 记录单条导入失败的原因。
type ImportError struct {
	Location string
	Reason   string
}

// ImportStats 汇总一次导入的计数与错误样例。
type ImportStats struct {
	Total        int
	Imported     int
	Deduplicated int
	Skipped      int
	Invalid      int
	Errors       []ImportError
}

func (s *ImportStats) addError(loc, reason string) {
	s.Invalid++
	if len(s.Errors) < MaxSampleErrors {
		s.Errors = append(s.Errors, ImportError{Location: loc, Reason: reason})
	}
}

// ImportOptions 控制导入时的默认元数据与行为。
type ImportOptions struct {
	DefaultSource     string
	DefaultConfidence uint8
	DefaultThreatType string
}

// NormalizeAndValidate 根据类型对原始 IOC 值进行校验和规范化，生成数据面可直接消费的键字节。
func NormalizeAndValidate(kind Kind, value string) (Kind, uint8, []byte, string, error) {
	v := strings.TrimSpace(value)
	if v == "" {
		return kind, 0, nil, "", fmt.Errorf("empty ioc value")
	}

	switch kind {
	case KindIPv4:
		return normalizeIP(v, true)
	case KindIPv6:
		return normalizeIP(v, false)
	case KindDomain, KindDomainSuffix:
		if strings.HasPrefix(v, "*.") {
			kind = KindDomainSuffix
			v = v[2:]
		}
		norm, err := normalizeDomain(v)
		if err != nil {
			return kind, 0, nil, "", err
		}
		return kind, 0, []byte(norm), norm, nil
	case KindURL:
		norm, err := normalizeURL(v)
		if err != nil {
			return kind, 0, nil, "", err
		}
		return kind, 0, []byte(norm), norm, nil
	case KindFileMD5, KindTLSJA3:
		norm, err := normalizeHex(v, 32)
		if err != nil {
			return kind, 0, nil, "", err
		}
		return kind, 0, []byte(norm), norm, nil
	case KindFileSHA1, KindCertSHA1:
		norm, err := normalizeHex(v, 40)
		if err != nil {
			return kind, 0, nil, "", err
		}
		return kind, 0, []byte(norm), norm, nil
	case KindFileSHA256, KindCertSHA256:
		norm, err := normalizeHex(v, 64)
		if err != nil {
			return kind, 0, nil, "", err
		}
		return kind, 0, []byte(norm), norm, nil
	default:
		return kind, 0, nil, "", fmt.Errorf("unknown ioc kind %d", kind)
	}
}

func normalizeIP(v string, expectV4 bool) (Kind, uint8, []byte, string, error) {
	var pfx netip.Prefix
	if strings.Contains(v, "/") {
		parsed, err := netip.ParsePrefix(v)
		if err != nil {
			return 0, 0, nil, "", fmt.Errorf("invalid cidr %q: %w", v, err)
		}
		pfx = parsed.Masked()
	} else {
		addr, err := netip.ParseAddr(v)
		if err != nil {
			return 0, 0, nil, "", fmt.Errorf("invalid ip %q: %w", v, err)
		}
		addr = addr.Unmap()
		pfx = netip.PrefixFrom(addr, addr.BitLen())
	}

	addr := pfx.Addr()
	if expectV4 {
		if !addr.Is4() {
			return KindIPv4, 0, nil, "", fmt.Errorf("expected ipv4, got %q", v)
		}
		b := addr.As4()
		return KindIPv4, uint8(pfx.Bits()), b[:], pfx.String(), nil
	}
	if !addr.Is6() || addr.Is4In6() {
		return KindIPv6, 0, nil, "", fmt.Errorf("expected ipv6, got %q", v)
	}
	b := addr.As16()
	return KindIPv6, uint8(pfx.Bits()), b[:], pfx.String(), nil
}

func normalizeDomain(v string) (string, error) {
	s := strings.ToLower(strings.TrimSuffix(v, "."))
	if len(s) == 0 || len(s) > MaxDomainLen {
		return "", fmt.Errorf("invalid domain length: %q", v)
	}
	if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return "", fmt.Errorf("invalid domain boundary: %q", v)
	}
	labels := strings.Split(s, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("invalid domain label in %q", v)
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid domain label hyphen in %q", v)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return "", fmt.Errorf("invalid domain character in %q", v)
			}
		}
	}
	return s, nil
}

func normalizeURL(v string) (string, error) {
	if len(v) > MaxURLLen {
		return "", fmt.Errorf("url exceeds %d bytes", MaxURLLen)
	}
	lower := strings.ToLower(v)
	var scheme string
	var rest string
	switch {
	case strings.HasPrefix(lower, "http://"):
		scheme = "http://"
		rest = v[7:]
	case strings.HasPrefix(lower, "https://"):
		scheme = "https://"
		rest = v[8:]
	default:
		return "", fmt.Errorf("unsupported url scheme in %q", v)
	}
	// 去除 fragment。
	if idx := strings.IndexByte(rest, '#'); idx >= 0 {
		rest = rest[:idx]
	}
	authEnd := strings.IndexAny(rest, "/?")
	var authority, pathQuery string
	if authEnd < 0 {
		authority = rest
		pathQuery = "/"
	} else {
		authority = rest[:authEnd]
		pathQuery = rest[authEnd:]
		if strings.HasPrefix(pathQuery, "?") {
			pathQuery = "/" + pathQuery
		}
	}
	if authority == "" || strings.Contains(authority, "@") {
		return "", fmt.Errorf("invalid url authority in %q", v)
	}
	host := authority
	portStr := ""
	if colon := strings.IndexByte(authority, ':'); colon >= 0 {
		host = authority[:colon]
		portStr = authority[colon+1:]
		if strings.Contains(portStr, ":") || portStr == "" {
			return "", fmt.Errorf("invalid url port in %q", v)
		}
		port := 0
		for i := 0; i < len(portStr); i++ {
			if portStr[i] < '0' || portStr[i] > '9' {
				return "", fmt.Errorf("non-numeric url port in %q", v)
			}
			port = port*10 + int(portStr[i]-'0')
			if port > 65535 {
				return "", fmt.Errorf("url port out of range in %q", v)
			}
		}
		if port == 0 {
			return "", fmt.Errorf("zero url port in %q", v)
		}
		if (scheme == "http://" && port == 80) || (scheme == "https://" && port == 443) {
			portStr = ""
		} else {
			portStr = fmt.Sprintf(":%d", port)
		}
	}
	normHost, err := normalizeDomain(host)
	if err != nil {
		return "", fmt.Errorf("invalid url host in %q: %w", v, err)
	}
	out := scheme + normHost + portStr + pathQuery
	if len(out) > MaxURLLen {
		return "", fmt.Errorf("normalized url exceeds %d bytes", MaxURLLen)
	}
	return out, nil
}

func normalizeHex(v string, expectedLen int) (string, error) {
	s := strings.ToLower(strings.TrimSpace(v))
	if len(s) != expectedLen {
		return "", fmt.Errorf("expected %d hex chars, got %d", expectedLen, len(s))
	}
	if _, err := hex.DecodeString(s); err != nil {
		return "", fmt.Errorf("invalid hex string: %w", err)
	}
	return s, nil
}
