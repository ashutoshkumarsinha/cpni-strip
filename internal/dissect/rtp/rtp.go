package rtp

// HeaderLen returns the byte length of the RTP header including CSRCs and
// extension, or 0 if the buffer is not a plausible RTP packet.
func HeaderLen(b []byte) int {
	if len(b) < 12 {
		return 0
	}
	v := b[0] >> 6
	if v != 2 {
		return 0
	}
	cc := int(b[0] & 0x0f)
	x := (b[0] >> 4) & 1
	off := 12 + cc*4
	if len(b) < off {
		return 0
	}
	if x == 1 {
		if len(b) < off+4 {
			return 0
		}
		extLen := int(b[off+2])<<8 | int(b[off+3]) // 32-bit words
		off += 4 + extLen*4
		if len(b) < off {
			return 0
		}
	}
	return off
}

// TruncatePayload returns a copy retaining only the RTP header (+ extensions).
// ok is false if the packet does not look like RTP.
func TruncatePayload(b []byte) (out []byte, stripped int, ok bool) {
	n := HeaderLen(b)
	if n == 0 {
		return nil, 0, false
	}
	if len(b) <= n {
		return b, 0, true
	}
	out = make([]byte, n)
	copy(out, b[:n])
	return out, len(b) - n, true
}
