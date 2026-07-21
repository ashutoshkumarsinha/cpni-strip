package diameter

import (
	"encoding/binary"
	"strings"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/transform"
)

// IETF / 3GPP AVP codes in default CPNI scope (§2.1a.2).
const (
	AVPUserName            = 1
	AVPCalledStationId     = 30
	AVPCallingStationId    = 31
	AVPSubscriptionId      = 443
	AVPSubscriptionIdData  = 444
	AVPSubscriptionIdType  = 450
	AVPPublicIdentity      = 601
	AVPMSISDN              = 701
	AVPUserIdentity        = 700
	Vendor3GPP             = 10415
)

// DefaultAVPNames maps config names to codes.
var DefaultAVPNames = map[string]uint32{
	"user-name":                   AVPUserName,
	"called-station-id":           AVPCalledStationId,
	"calling-station-id":          AVPCallingStationId,
	"subscription-id":             AVPSubscriptionId,
	"subscription-id-data":        AVPSubscriptionIdData,
	"public-identity":             AVPPublicIdentity,
	"msisdn":                      AVPMSISDN,
	"user-identity":               AVPUserIdentity,
	"wildcarded-public-identity":  634,
	"wildcarded-impu":             636,
	"sip-auth-data-item":          612,
	"subscription-data":           1400,
	"terminal-information":        1401,
	"confidentiality-key":         625,
	"integrity-key":               626,
	"sip-authorization":           608,
}

// LooksLike reports whether payload looks like a Diameter message (version=1).
func LooksLike(payload []byte) bool {
	if len(payload) < 20 {
		return false
	}
	if payload[0] != 1 {
		return false
	}
	length := uint32(payload[1])<<16 | uint32(payload[2])<<8 | uint32(payload[3])
	return length >= 20 && int(length) <= len(payload)+4096
}

// Dissect walks Diameter AVPs and returns FieldRefs for CPNI data.
func Dissect(packet []byte, payloadOff int, profile *config.DiameterProfile) []transform.FieldRef {
	if payloadOff < 0 || payloadOff+20 > len(packet) {
		return nil
	}
	payload := packet[payloadOff:]
	if !LooksLike(payload) {
		return nil
	}
	msgLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	if msgLen > len(payload) {
		msgLen = len(payload)
	}

	want := defaultWantCodes()
	if profile != nil && len(profile.AVPs) > 0 {
		want = map[uint32]struct{}{}
		for _, name := range profile.AVPs {
			if code, ok := DefaultAVPNames[strings.ToLower(name)]; ok {
				want[code] = struct{}{}
			}
		}
		// Always include Subscription-Id-Data when Subscription-Id is listed.
		if _, ok := want[AVPSubscriptionId]; ok {
			want[AVPSubscriptionIdData] = struct{}{}
		}
	}

	var fields []transform.FieldRef
	walkAVPs(packet, payloadOff+20, payloadOff+msgLen, want, &fields, profile)
	return fields
}

func defaultWantCodes() map[uint32]struct{} {
	return map[uint32]struct{}{
		AVPUserName:           {},
		AVPCalledStationId:    {},
		AVPCallingStationId:   {},
		AVPSubscriptionId:     {},
		AVPSubscriptionIdData: {},
		AVPPublicIdentity:     {},
		AVPMSISDN:             {},
		AVPUserIdentity:       {},
		634: {}, 636: {}, 612: {}, 1400: {}, 1401: {},
		625: {}, 626: {}, 608: {},
	}
}

func walkAVPs(packet []byte, start, end int, want map[uint32]struct{}, out *[]transform.FieldRef, profile *config.DiameterProfile) {
	off := start
	for off+8 <= end {
		code := binary.BigEndian.Uint32(packet[off : off+4])
		flags := packet[off+4]
		avpLen := int(packet[off+5])<<16 | int(packet[off+6])<<8 | int(packet[off+7])
		if avpLen < 8 || off+avpLen > end {
			return
		}
		headerLen := 8
		if flags&0x80 != 0 { // Vendor-Specific
			if avpLen < 12 {
				return
			}
			headerLen = 12
		}
		dataOff := off + headerLen
		dataLen := avpLen - headerLen
		if dataLen < 0 {
			return
		}

		_, hit := want[code]
		grouped := code == AVPSubscriptionId || code == AVPUserIdentity || code == 612 || code == 1400 || code == 1401
		if grouped {
			walkAVPs(packet, dataOff, dataOff+dataLen, want, out, profile)
		} else if hit && dataLen > 0 {
			enc := transform.EncodingUTF8
			if code == AVPMSISDN {
				enc = transform.EncodingTBCD
			}
			// Auth vectors / keys: always zero via mask encoding raw
			kind := "diameter.avp." + itoa(code)
			if code == 625 || code == 626 || code == 608 {
				kind = "diameter.auth_vector"
				enc = transform.EncodingRaw
			}
			*out = append(*out, transform.FieldRef{
				Layer:    "diameter",
				Offset:   dataOff,
				Len:      dataLen,
				Encoding: enc,
				Kind:     kind,
			})
		}

		// AVPs padded to 32-bit boundary
		padded := (avpLen + 3) &^ 3
		off += padded
	}
}

func itoa(u uint32) string {
	if u == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for u > 0 {
		i--
		b[i] = byte('0' + u%10)
		u /= 10
	}
	return string(b[i:])
}
