package sip

import (
	"bytes"
	"fmt"
	"strconv"
)

// SetContentLength rewrites Content-Length to match bodyLen and returns a new message.
func SetContentLength(msg []byte, bodyLen int) ([]byte, error) {
	headerEnd := bytes.Index(msg, []byte("\r\n\r\n"))
	if headerEnd < 0 {
		return nil, fmt.Errorf("sip: missing header terminator")
	}
	hdrBlock := msg[:headerEnd]
	body := msg[headerEnd+4:]
	if len(body) > bodyLen {
		body = body[:bodyLen]
	}

	clVal := strconv.Itoa(bodyLen)
	var out bytes.Buffer
	lines := bytes.Split(hdrBlock, []byte("\r\n"))
	found := false
	for i, line := range lines {
		if i > 0 && len(line) == 0 {
			continue
		}
		name, _, ok := splitHeader(line)
		if ok && stringsEqualFold(CompactExpand(name), "Content-Length") {
			out.WriteString("Content-Length: ")
			out.WriteString(clVal)
			out.WriteString("\r\n")
			found = true
			continue
		}
		out.Write(line)
		out.WriteString("\r\n")
	}
	if !found {
		out.WriteString("Content-Length: ")
		out.WriteString(clVal)
		out.WriteString("\r\n")
	}
	out.WriteString("\r\n")
	out.Write(body)
	return out.Bytes(), nil
}
