package ana

import (
	"fmt"
	"net/netip"
)

const second = 1000000000

// AuthFailure 是解析器终态认证失败的本地投影，不是 T12 话单。
type AuthFailure struct {
	TimestampNS int64      `json:"ts_unix_ns"`
	Source      netip.Addr `json:"src_ip"`
	Target      netip.Addr `json:"dst_ip"`
	Service     string     `json:"service"`
}

type authKey struct {
	source, target netip.Addr
	service        string
}

func validateAuth(batch Batch) error {
	start, end := batch.Start*second, (batch.Start+batch.Duration)*second
	previous := start
	for i, event := range batch.AuthFailures {
		if event.TimestampNS < previous || event.TimestampNS >= end ||
			!validIP(event.Source) || !validIP(event.Target) {
			return fmt.Errorf("认证失败事件 %d 的地址无效、事务时间越窗或乱序", i+1)
		}
		switch event.Service {
		case "ssh", "rdp", "ftp", "telnet", "smb", "db", "http", "ldap", "kerberos", "ntlm", "radius":
		default:
			return fmt.Errorf("认证失败事件 %d 的服务类型未知: %q", i+1, event.Service)
		}
		previous = event.TimestampNS
	}
	return nil
}

func (e *Engine) detectAuth(batch Batch, result *Result) {
	window := e.config.AuthWindow * second
	for key, recent := range e.auth {
		if recent[len(recent)-1] <= batch.Start*second-window {
			delete(e.auth, key)
		}
	}
	for _, event := range batch.AuthFailures {
		key := authKey{event.Source, event.Target, event.Service}
		recent, tracked := e.auth[key]
		if !tracked && len(e.auth) == e.config.MaxAuthKeys {
			result.UntrackedAuthFailures++
			continue
		}
		cutoff := event.TimestampNS - window
		expired := 0
		for expired < len(recent) && recent[expired] <= cutoff {
			expired++
		}
		recent = append(recent[:0], recent[expired:]...)
		if len(recent) == e.config.AuthFailures {
			copy(recent, recent[1:])
			recent[len(recent)-1] = event.TimestampNS
		} else {
			recent = append(recent, event.TimestampNS)
			if len(recent) == e.config.AuthFailures {
				result.Findings = append(result.Findings, Finding{
					Kind: "brute_force", Start: batch.Start, Duration: batch.Duration,
					Source: event.Source, Target: event.Target, Service: event.Service,
					TimestampNS: event.TimestampNS, Count: uint64(len(recent)),
				})
			}
		}
		e.auth[key] = recent
	}
}
