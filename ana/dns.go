// author : devin_ai

package ana

import (
	"math"
	"net/netip"
	"strings"
)

const dnsTypeTXT = 16

func normalizeDNS(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func validDNSName(name string) bool {
	if len(name) == 0 || len(name) > 254 {
		return false
	}
	name = strings.TrimSuffix(name, ".")
	if len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) < 1 || len(label) > 63 {
			return false
		}
		for i := range label {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func (q DNSQuery) valid() bool {
	if !validIP(q.Source) || q.Type == 0 || !validDNSName(q.Name) || !validDNSName(q.Domain) {
		return false
	}
	name, domain := normalizeDNS(q.Name), normalizeDNS(q.Domain)
	return strings.Contains(domain, ".") && (name == domain || strings.HasSuffix(name, "."+domain))
}

// 常见英文网络标签的二元组词表。 / Bigram lexicon learned from common English network labels.
var commonBigrams = func() [65536]bool {
	var model [65536]bool
	corpus := "access account address analytics application archive assets authentication backup bandwidth browser certificate client cloud collection community configuration connection console content controller data database delivery development distribution documentation domain download education enterprise example gateway global healthcare helpdesk hosting identity infrastructure integration internet knowledge library location mail management marketplace media message monitoring network notification office operations organization portal production project protection public reference registry reporting repository research resource routing security service session software status storage support system technology telephone testing tracking training transfer transport university update username validation version website wireless workspace"
	for _, word := range strings.Fields(corpus) {
		for i := 1; i < len(word); i++ {
			model[uint16(word[i-1])<<8|uint16(word[i])] = true
		}
	}
	return model
}()

func entropy(label string) float64 {
	var counts [256]uint8
	for i := range label {
		counts[label[i]]++
	}
	var value float64
	for _, n := range counts {
		if n != 0 {
			p := float64(n) / float64(len(label))
			value -= p * math.Log2(p)
		}
	}
	return value
}

func rareBigramRatio(label string) float64 {
	rare := 0
	for i := 1; i < len(label); i++ {
		if !commonBigrams[uint16(label[i-1])<<8|uint16(label[i])] {
			rare++
		}
	}
	return float64(rare) / float64(len(label)-1)
}

type dnsKey struct {
	source netip.Addr
	domain string
}

type dnsCounts struct {
	queries, txt uint64
	dga, tunnel  bool
}

func (e *Engine) detectDNS(batch Batch, result *Result) {
	groups := make(map[dnsKey]dnsCounts)
	for _, query := range batch.DNS {
		name, domain := normalizeDNS(query.Name), normalizeDNS(query.Domain)
		key := dnsKey{query.Source.Unmap(), domain}
		counts := groups[key]
		counts.queries++
		if query.Type == dnsTypeTXT {
			counts.txt++
		}
		if !counts.dga {
			label, _, _ := strings.Cut(domain, ".")
			counts.dga = len(label) >= e.config.DGAMinLabel &&
				entropy(label) >= e.config.DGAEntropy && rareBigramRatio(label) >= e.config.DGARare
		}
		if !counts.tunnel && name != domain {
			for _, label := range strings.Split(name[:len(name)-len(domain)-1], ".") {
				if len(label) >= e.config.TunnelMinLabel && entropy(label) >= e.config.TunnelEntropy {
					counts.tunnel = true
					break
				}
			}
		}
		groups[key] = counts
	}
	for key, counts := range groups {
		finding := Finding{Start: batch.Start, Duration: batch.Duration, Source: key.source, Domain: key.domain}
		if counts.dga {
			finding.Kind, finding.Count = "dga", counts.queries
			result.Findings = append(result.Findings, finding)
		}
		txtRate := float64(counts.txt) / float64(batch.Duration)
		if counts.tunnel || txtRate >= e.config.TXTPerSecond {
			finding.Kind, finding.Count, finding.Rate = "dns_tunnel", counts.queries, txtRate
			result.Findings = append(result.Findings, finding)
		}
	}
}
