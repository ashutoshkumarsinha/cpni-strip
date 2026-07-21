package rtcp

// Packet types (RFC 3550).
const (
	ptSR   = 200
	ptRR   = 201
	ptSDES = 202
	ptBYE  = 203
	ptAPP  = 204
)

// SDES item types.
const (
	sdesEND   = 0
	sdesCNAME = 1
	sdesNAME  = 2
	sdesEMAIL = 3
	sdesPHONE = 4
)

// Sanitize zeros SDES CNAME/NAME/EMAIL/PHONE values and APP payloads in place.
// SR/RR statistics and packet lengths are preserved. Returns bytes zeroed.
func Sanitize(b []byte) int {
	off := 0
	n := 0
	for off+4 <= len(b) {
		v := b[off] >> 6
		if v != 2 {
			break
		}
		pt := b[off+1]
		length := int(b[off+2])<<8 | int(b[off+3]) // 32-bit words after common header
		pktLen := (length + 1) * 4
		if pktLen < 4 || off+pktLen > len(b) {
			break
		}
		pkt := b[off : off+pktLen]
		switch pt {
		case ptSDES:
			n += sanitizeSDES(pkt)
		case ptAPP:
			n += sanitizeAPP(pkt)
		}
		off += pktLen
	}
	return n
}

func sanitizeSDES(pkt []byte) int {
	if len(pkt) < 4 {
		return 0
	}
	sc := int(pkt[0] & 0x1f)
	off := 4
	n := 0
	for i := 0; i < sc && off+4 <= len(pkt); i++ {
		off += 4 // SSRC
		for off < len(pkt) {
			itemType := pkt[off]
			if itemType == sdesEND {
				off++
				// pad to 32-bit boundary
				for off%4 != 0 && off < len(pkt) {
					off++
				}
				break
			}
			if off+1 >= len(pkt) {
				return n
			}
			itemLen := int(pkt[off+1])
			if off+2+itemLen > len(pkt) {
				return n
			}
			if itemType >= sdesCNAME && itemType <= sdesPHONE {
				for j := 0; j < itemLen; j++ {
					if pkt[off+2+j] != 0 {
						pkt[off+2+j] = 0
						n++
					}
				}
			}
			off += 2 + itemLen
		}
	}
	return n
}

func sanitizeAPP(pkt []byte) int {
	// header(4) + SSRC(4) + name(4) + data...
	if len(pkt) < 12 {
		return 0
	}
	n := 0
	for i := 8; i < len(pkt); i++ {
		if pkt[i] != 0 {
			pkt[i] = 0
			n++
		}
	}
	return n
}
