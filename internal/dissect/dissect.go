package dissect

import (
	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/dissect/diameter"
	"github.com/deeproot/cpni-strip/internal/dissect/layers"
	"github.com/deeproot/cpni-strip/internal/dissect/sip"
	"github.com/deeproot/cpni-strip/internal/transform"
)

// Context carries profile knobs for a run.
type Context struct {
	Profile *config.Profile
	// SIPPorts / DiameterPorts extend well-known port detection.
	SIPPorts      map[uint16]struct{}
	DiameterPorts map[uint16]struct{}
}

func NewContext(profile *config.Profile) *Context {
	return &Context{
		Profile: profile,
		SIPPorts: map[uint16]struct{}{
			5060: {}, 5061: {},
		},
		DiameterPorts: map[uint16]struct{}{
			3868: {},
		},
	}
}

// PacketResult is the dissection outcome for one frame.
type PacketResult struct {
	Frame  layers.Frame
	Fields []transform.FieldRef
	SIP    bool
	Diam   bool
}

// Analyze parses L2–L4 and runs SIP/Diameter dissectors when applicable.
func (c *Context) Analyze(packetID uint64, data []byte, linkType uint32) PacketResult {
	var out PacketResult
	frame, ok := layers.Parse(data, linkType)
	if !ok {
		return out
	}
	out.Frame = frame

	if frame.Payload <= 0 || frame.Payload >= len(data) {
		return out
	}

	var sipProf *config.SIPProfile
	var diamProf *config.DiameterProfile
	if c.Profile != nil {
		sipProf = c.Profile.Protocols.SIP
		diamProf = c.Profile.Protocols.Diameter
	}

	payload := data[frame.Payload:]
	_, sipPort := c.SIPPorts[frame.SrcPort]
	if !sipPort {
		_, sipPort = c.SIPPorts[frame.DstPort]
	}
	_, diamPort := c.DiameterPorts[frame.SrcPort]
	if !diamPort {
		_, diamPort = c.DiameterPorts[frame.DstPort]
	}

	if sipPort || sip.LooksLike(payload) {
		fields := sip.Dissect(data, frame.Payload, sipProf)
		for i := range fields {
			fields[i].PacketID = packetID
		}
		out.Fields = append(out.Fields, fields...)
		out.SIP = len(fields) > 0 || sip.LooksLike(payload)
	}

	if diamPort || diameter.LooksLike(payload) {
		fields := diameter.Dissect(data, frame.Payload, diamProf)
		for i := range fields {
			fields[i].PacketID = packetID
		}
		out.Fields = append(out.Fields, fields...)
		out.Diam = len(fields) > 0 || diameter.LooksLike(payload)
	}

	return out
}
