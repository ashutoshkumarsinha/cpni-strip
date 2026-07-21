package checksum

import "encoding/binary"

// IPv4Header recomputes the IPv4 header checksum in place.
// hdr must start at the IPv4 header; ihl is header length in bytes (typically 20).
func IPv4Header(hdr []byte) {
	if len(hdr) < 20 {
		return
	}
	ihl := int(hdr[0]&0x0F) * 4
	if ihl < 20 || ihl > len(hdr) {
		ihl = 20
	}
	hdr[10], hdr[11] = 0, 0
	sum := onesComplement(hdr[:ihl])
	binary.BigEndian.PutUint16(hdr[10:12], sum)
}

// UDP recomputes the UDP checksum including IPv4/IPv6 pseudo-header.
// src/dst are 4 or 16 bytes; udp includes header+payload with checksum field zeroed first.
func UDP(src, dst []byte, udp []byte) {
	if len(udp) < 8 {
		return
	}
	udp[6], udp[7] = 0, 0
	sum := pseudoHeaderSum(src, dst, 17, uint32(len(udp)))
	sum += onesComplementSum(udp)
	binary.BigEndian.PutUint16(udp[6:8], fold(sum))
}

// TCP recomputes the TCP checksum including pseudo-header.
func TCP(src, dst []byte, tcp []byte) {
	if len(tcp) < 20 {
		return
	}
	tcp[16], tcp[17] = 0, 0
	sum := pseudoHeaderSum(src, dst, 6, uint32(len(tcp)))
	sum += onesComplementSum(tcp)
	binary.BigEndian.PutUint16(tcp[16:18], fold(sum))
}

func pseudoHeaderSum(src, dst []byte, proto byte, length uint32) uint32 {
	var sum uint32
	sum += onesComplementSum(src)
	sum += onesComplementSum(dst)
	if len(src) == 4 {
		sum += uint32(proto)
		sum += length
	} else {
		// IPv6 pseudo-header: length is 32-bit, next-header, zeros zero.
		sum += length >> 16
		sum += length & 0xffff
		sum += uint32(proto)
	}
	return sum
}

func onesComplement(b []byte) uint16 {
	return fold(onesComplementSum(b))
}

func onesComplementSum(b []byte) uint32 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	return sum
}

func fold(sum uint32) uint16 {
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
