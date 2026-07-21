package diameter

import (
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
	AVPUserIdentity        = 700
	AVPMSISDN              = 701
	AVPWildcardedPublicID  = 634
	AVPWildcardedIMPU      = 636
	AVPSIPAuthDataItem     = 612
	AVPSIPAuthorization    = 608
	AVPConfidentialityKey  = 625
	AVPIntegrityKey        = 626
	AVPSubscriptionData    = 1400
	AVPTerminalInformation = 1401
	Vendor3GPP             = 10415
)

// DefaultAVPNames maps config names (case-insensitive) to codes.
var DefaultAVPNames = map[string]uint32{
	"user-name":                  AVPUserName,
	"called-station-id":          AVPCalledStationId,
	"calling-station-id":         AVPCallingStationId,
	"subscription-id":            AVPSubscriptionId,
	"subscription-id-data":       AVPSubscriptionIdData,
	"subscription-id-type":       AVPSubscriptionIdType,
	"public-identity":            AVPPublicIdentity,
	"msisdn":                     AVPMSISDN,
	"user-identity":              AVPUserIdentity,
	"wildcarded-public-identity": AVPWildcardedPublicID,
	"wildcarded-impu":            AVPWildcardedIMPU,
	"sip-auth-data-item":         AVPSIPAuthDataItem,
	"subscription-data":          AVPSubscriptionData,
	"terminal-information":       AVPTerminalInformation,
	"confidentiality-key":        AVPConfidentialityKey,
	"integrity-key":              AVPIntegrityKey,
	"sip-authorization":          AVPSIPAuthorization,
}

// LooksLike reports whether payload looks like a Diameter message (version=1).
func LooksLike(payload []byte) bool {
	if len(payload) < 20 {
		return false
	}
	if payload[0] != 1 {
		return false
	}
	length := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
	return length >= 20 && length <= len(payload)+4096
}

// Dissect walks Diameter AVPs and returns FieldRefs for CPNI data.
func Dissect(packet []byte, payloadOff int, profile *config.DiameterProfile) []transform.FieldRef {
	if payloadOff < 0 || payloadOff+20 > len(packet) {
		return nil
	}
	if !LooksLike(packet[payloadOff:]) {
		return nil
	}
	msg, err := ParseMessage(packet, payloadOff)
	if err != nil {
		return nil
	}
	want := resolveWant(profile)
	var fields []transform.FieldRef
	collectFields(packet, msg.AVPs, want, profile, &fields)
	return fields
}

func resolveWant(profile *config.DiameterProfile) map[uint32]struct{} {
	if profile == nil || len(profile.AVPs) == 0 {
		return defaultWantCodes()
	}
	want := map[uint32]struct{}{}
	for _, name := range profile.AVPs {
		if code, ok := DefaultAVPNames[strings.ToLower(name)]; ok {
			want[code] = struct{}{}
		}
	}
	if _, ok := want[AVPSubscriptionId]; ok {
		want[AVPSubscriptionIdData] = struct{}{}
	}
	// Auth vectors always in scope (zeroed during sanitize).
	want[AVPConfidentialityKey] = struct{}{}
	want[AVPIntegrityKey] = struct{}{}
	want[AVPSIPAuthorization] = struct{}{}
	want[AVPSIPAuthDataItem] = struct{}{}
	return want
}

func defaultWantCodes() map[uint32]struct{} {
	return map[uint32]struct{}{
		AVPUserName: {}, AVPCalledStationId: {}, AVPCallingStationId: {},
		AVPSubscriptionId: {}, AVPSubscriptionIdData: {},
		AVPPublicIdentity: {}, AVPMSISDN: {}, AVPUserIdentity: {},
		AVPWildcardedPublicID: {}, AVPWildcardedIMPU: {},
		AVPSIPAuthDataItem: {}, AVPSubscriptionData: {}, AVPTerminalInformation: {},
		AVPConfidentialityKey: {}, AVPIntegrityKey: {}, AVPSIPAuthorization: {},
	}
}

func collectFields(buf []byte, avps []AVP, want map[uint32]struct{}, profile *config.DiameterProfile, out *[]transform.FieldRef) {
	for _, a := range avps {
		_, hit := want[a.Code]
		if len(a.Children) > 0 {
			collectFields(buf, a.Children, want, profile, out)
			continue
		}
		if !hit || a.DataLen <= 0 {
			continue
		}
		enc := transform.EncodingUTF8
		kind := "diameter.avp." + itoa(a.Code)
		switch a.Code {
		case AVPMSISDN:
			enc = transform.EncodingTBCD
		case AVPConfidentialityKey, AVPIntegrityKey, AVPSIPAuthorization:
			enc = transform.EncodingRaw
			kind = "diameter.auth_vector"
		case AVPPublicIdentity, AVPWildcardedPublicID, AVPWildcardedIMPU:
			// Prefer URI userinfo spans when data looks like a SIP/tel URI.
			spans := sipURIFields(buf, a.DataOff, a.DataLen, kind)
			if len(spans) > 0 {
				*out = append(*out, spans...)
				continue
			}
		case AVPUserName:
			if profile == nil || profile.PreserveNAIRealm {
				if f := naiLocalPartField(buf, a.DataOff, a.DataLen); f != nil {
					*out = append(*out, *f)
					continue
				}
			}
		}
		*out = append(*out, transform.FieldRef{
			Layer:    "diameter",
			Offset:   a.DataOff,
			Len:      a.DataLen,
			Encoding: enc,
			Kind:     kind,
		})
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
