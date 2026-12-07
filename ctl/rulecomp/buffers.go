// author : devin_ai

package rulecomp

/*
#cgo CFLAGS: -std=c11 -I${SRCDIR}/../../dp/detect -I${SRCDIR}/../../dp/include
#include "rule.h"
*/
import "C"

// 常用逻辑缓冲区 ID，与 dp/detect/rule.h 中 enum rule_buffer 一致。
// Common logical buffer IDs, mirroring enum rule_buffer in dp/detect/rule.h.
const (
	BufferPayload       uint16 = C.RULE_BUFFER_PAYLOAD
	BufferHTTPURI       uint16 = C.RULE_BUFFER_HTTP_URI
	BufferHTTPMethod    uint16 = C.RULE_BUFFER_HTTP_METHOD
	BufferHTTPHeader    uint16 = C.RULE_BUFFER_HTTP_HEADER
	BufferHTTPHost      uint16 = C.RULE_BUFFER_HTTP_HOST
	BufferHTTPUserAgent uint16 = C.RULE_BUFFER_HTTP_USER_AGENT
	BufferDNSQuery      uint16 = C.RULE_BUFFER_DNS_QUERY
	BufferTLSSNI        uint16 = C.RULE_BUFFER_TLS_SNI
	BufferFileData      uint16 = C.RULE_BUFFER_FILE_DATA
)
