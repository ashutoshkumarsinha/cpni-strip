package pipeline

import (
	"sync/atomic"

	"github.com/deeproot/cpni-strip/internal/config"
	"github.com/deeproot/cpni-strip/internal/crypto"
	"github.com/deeproot/cpni-strip/internal/dissect"
	"github.com/deeproot/cpni-strip/internal/dissect/diameter"
	"github.com/deeproot/cpni-strip/internal/dissect/gtp"
	"github.com/deeproot/cpni-strip/internal/dissect/ipfrag"
	"github.com/deeproot/cpni-strip/internal/dissect/isup"
	"github.com/deeproot/cpni-strip/internal/dissect/layers"
	"github.com/deeproot/cpni-strip/internal/dissect/media"
	"github.com/deeproot/cpni-strip/internal/dissect/radius"
	"github.com/deeproot/cpni-strip/internal/dissect/rtcp"
	"github.com/deeproot/cpni-strip/internal/dissect/rtp"
	"github.com/deeproot/cpni-strip/internal/dissect/sip"
	"github.com/deeproot/cpni-strip/internal/metrics"
	"github.com/deeproot/cpni-strip/internal/pcapio"
	"github.com/deeproot/cpni-strip/internal/transform"
)

// runState holds shared pipeline state for sequential and parallel execution.
type runState struct {
	opts        Options
	collector   *metrics.Collector
	reader      pcapio.Reader
	writer      pcapio.Writer
	eng         *transform.Engine
	action      transform.Action
	sipProf     *config.SIPProfile
	diamProf    *config.DiameterProfile
	radProf     *config.RADIUSProfile
	gtpProf     *config.GTPProfile
	isupProf    *config.ISUPProfile
	dctx        *dissect.Context
	sipReasm    *sip.Reassembler
	fragReasm   *ipfrag.Reassembler
	portMap     *media.Table
	wantMedia   bool
	total       uint64
	transformed uint64
	skipped     uint64
	dispatchSeq uint64
}

func newRunState(opts Options, collector *metrics.Collector, reader pcapio.Reader, writer pcapio.Writer) *runState {
	eng := &transform.Engine{Mode: opts.Mode, MaskChar: 'X'}
	var sipProf *config.SIPProfile
	var diamProf *config.DiameterProfile
	var radProf *config.RADIUSProfile
	var gtpProf *config.GTPProfile
	var isupProf *config.ISUPProfile
	if opts.Profile != nil && opts.Profile.Protocols.SIP != nil {
		sipProf = opts.Profile.Protocols.SIP
		if sipProf.MaskChar != "" {
			eng.MaskChar = sipProf.MaskChar[0]
		}
		eng.PreserveDomain = sipProf.PreserveDomain
	}
	if opts.Profile != nil && opts.Profile.Protocols.Diameter != nil {
		diamProf = opts.Profile.Protocols.Diameter
		if diamProf.MaskChar != "" && eng.MaskChar == 'X' {
			eng.MaskChar = diamProf.MaskChar[0]
		}
	}
	if opts.Profile != nil {
		radProf = opts.Profile.Protocols.RADIUS
		gtpProf = opts.Profile.Protocols.GTP
		isupProf = opts.Profile.Protocols.ISUP
		eng.NormalizeE164 = opts.Profile.NormalizeE164
	}
	if opts.Salt != nil {
		eng.Hasher = &crypto.HMACHasher{Salt: opts.Salt.Bytes}
	}
	wantMedia := opts.StripMedia
	if opts.Profile != nil && opts.Profile.Protocols.RTP != nil &&
		opts.Profile.Protocols.RTP.Action == "strip_payload" {
		wantMedia = true
	}
	return &runState{
		opts:      opts,
		collector: collector,
		reader:    reader,
		writer:    writer,
		eng:       eng,
		action:    transform.Action(opts.Mode),
		sipProf:   sipProf,
		diamProf:  diamProf,
		radProf:   radProf,
		gtpProf:   gtpProf,
		isupProf:  isupProf,
		dctx:      dissect.NewContext(opts.Profile),
		sipReasm:  sip.NewReassembler(opts.Engine.MaxReassemblyBytes, opts.Engine.SessionTTLSecs),
		fragReasm: ipfrag.New(opts.Engine.MaxReassemblyBytes, opts.Engine.SessionTTLSecs),
		portMap:   media.NewTable(opts.Engine.SessionTTLSecs),
		wantMedia: wantMedia,
	}
}

// transformPacket applies protocol sanitizers in place. Session learning and
// fragment reassembly must already have been performed by the caller.
func (s *runState) transformPacket(pkt *pcapio.Packet) (touched bool, err error) {
	frame, ok := layers.Parse(pkt.Data, pkt.LinkType)

	if ok && frame.Payload > 0 && frame.Payload < len(pkt.Data) {
		payload := pkt.Data[frame.Payload:]
		switch frame.L4Proto {
		case layers.ProtoUDP:
			if sip.LooksLike(payload) {
				nmsg, stats, serr := sip.SanitizeMessage(payload, sip.SanitizeOptions{
					Profile:           s.sipProf,
					Action:            s.action,
					MaskChar:          s.eng.MaskChar,
					Hasher:            s.eng.Hasher,
					AllowLengthChange: true,
					PreserveCallID:    s.sipProf == nil || s.sipProf.PreserveCallID,
					ScanBodies:        s.sipProf == nil || s.sipProf.ScanBodies,
					NormalizeE164:     s.eng.NormalizeE164,
				})
				if serr != nil {
					if s.opts.Strict {
						return false, serr
					}
					atomic.AddUint64(&s.skipped, 1)
					s.collector.Warn("sip_sanitize_errors", 1)
				} else if stats.URIsObfuscated+stats.DisplayMasked+stats.AuthUserMasked+stats.SDPLinesTouched > 0 || stats.ContentLenRewrote {
					if rerr := replaceUDPPayload(pkt, frame, nmsg, s.opts.PreserveWireLen); rerr != nil {
						if s.opts.Strict {
							return false, rerr
						}
						atomic.AddUint64(&s.skipped, 1)
					} else {
						touched = true
						recordSIPStats(s.collector, stats)
						logVerboseEvents(s.opts, pkt.Seq, stats.Events)
						frame, _ = layers.Parse(pkt.Data, pkt.LinkType)
					}
				}
			} else if radius.IsPort(frame.SrcPort) || radius.IsPort(frame.DstPort) {
				stats, serr := radius.SanitizeMessage(payload, radius.SanitizeOptions{
					Profile: s.radProf, Action: s.action, MaskChar: s.eng.MaskChar, Hasher: s.eng.Hasher,
				})
				if serr != nil {
					if s.opts.Strict {
						return false, serr
					}
					atomic.AddUint64(&s.skipped, 1)
					s.collector.Warn("radius_sanitize_errors", 1)
				} else if stats.AttrsMasked > 0 {
					touched = true
					s.collector.Add("radius_attributes_dropped", uint64(stats.AttrsMasked))
					recomputeChecksums(pkt.Data, frame)
				}
			} else if gtp.IsPort(frame.SrcPort) || gtp.IsPort(frame.DstPort) {
				teidBefore := gtpHeaderTEID(payload)
				stats, serr := gtp.SanitizeMessage(payload, gtp.SanitizeOptions{
					Profile: s.gtpProf, Action: s.action, MaskChar: s.eng.MaskChar, Hasher: s.eng.Hasher,
				})
				if serr != nil {
					if s.opts.Strict {
						return false, serr
					}
					atomic.AddUint64(&s.skipped, 1)
					s.collector.Warn("gtp_sanitize_errors", 1)
				} else if stats.IEsMasked > 0 {
					touched = true
					s.collector.Add("gtp_ies_masked", uint64(stats.IEsMasked))
					if teidBefore == gtpHeaderTEID(payload) {
						s.collector.Add("gtp_teid_preserved", 1)
					}
					recomputeChecksums(pkt.Data, frame)
				}
			} else if radius.LooksLike(payload) {
				stats, serr := radius.SanitizeMessage(payload, radius.SanitizeOptions{
					Profile: s.radProf, Action: s.action, MaskChar: s.eng.MaskChar, Hasher: s.eng.Hasher,
				})
				if serr != nil {
					if s.opts.Strict {
						return false, serr
					}
					atomic.AddUint64(&s.skipped, 1)
					s.collector.Warn("radius_sanitize_errors", 1)
				} else if stats.AttrsMasked > 0 {
					touched = true
					s.collector.Add("radius_attributes_dropped", uint64(stats.AttrsMasked))
					recomputeChecksums(pkt.Data, frame)
				}
			} else if isup.LooksLike(payload) {
				stats, serr := isup.SanitizeMessage(payload, isup.SanitizeOptions{
					Profile: s.isupProf, Action: s.action, MaskChar: s.eng.MaskChar, Hasher: s.eng.Hasher,
				})
				if serr != nil {
					if s.opts.Strict {
						return false, serr
					}
					atomic.AddUint64(&s.skipped, 1)
					s.collector.Warn("isup_sanitize_errors", 1)
				} else if stats.ParamsMasked > 0 {
					touched = true
					s.collector.Add("isup_parameters_masked", uint64(stats.ParamsMasked))
					recomputeChecksums(pkt.Data, frame)
				}
			} else if s.wantMedia {
				if kind, mok := s.portMap.Lookup(frame.SrcPort, frame.DstPort); mok {
					switch kind {
					case media.KindRTP:
						if trunc, n, rok := rtp.TruncatePayload(payload); rok && n > 0 {
							if rerr := replaceUDPPayload(pkt, frame, trunc, s.opts.PreserveWireLen); rerr == nil {
								s.collector.Add("rtp_payload_bytes_stripped", uint64(n))
								touched = true
								frame, _ = layers.Parse(pkt.Data, pkt.LinkType)
							}
						}
					case media.KindRTCP:
						if n := rtcp.Sanitize(payload); n > 0 {
							s.collector.Add("rtcp_sdes_zeroed", uint64(n))
							touched = true
							recomputeChecksums(pkt.Data, frame)
						}
					}
				}
			}
		case layers.ProtoSCTP:
			isupPayload := payload
			isupOff := 0
			if m3ua, off, ok := isup.ExtractFromM3UA(payload); ok {
				isupPayload = m3ua
				isupOff = off
			}
			if isup.LooksLike(isupPayload) {
				stats, serr := isup.SanitizeMessage(isupPayload, isup.SanitizeOptions{
					Profile: s.isupProf, Action: s.action, MaskChar: s.eng.MaskChar, Hasher: s.eng.Hasher,
				})
				if serr != nil {
					if s.opts.Strict {
						return false, serr
					}
					atomic.AddUint64(&s.skipped, 1)
					s.collector.Warn("isup_sanitize_errors", 1)
				} else if stats.ParamsMasked > 0 {
					if isupOff > 0 {
						copy(payload[isupOff:isupOff+len(isupPayload)], isupPayload)
					}
					touched = true
					s.collector.Add("isup_parameters_masked", uint64(stats.ParamsMasked))
					recomputeChecksums(pkt.Data, frame)
				}
			}
		case layers.ProtoTCP:
			if isSIPPort(frame) || sip.LooksLike(payload) {
				// Reassembly Feed happens on reader; sanitize complete messages in-place.
				if sip.LooksLike(payload) && completeSIPMessage(payload) {
					nmsg, stats, serr := sip.SanitizeMessage(payload, sip.SanitizeOptions{
						Profile:           s.sipProf,
						Action:            s.action,
						MaskChar:          s.eng.MaskChar,
						Hasher:            s.eng.Hasher,
						AllowLengthChange: false,
						PreserveCallID:    s.sipProf == nil || s.sipProf.PreserveCallID,
						ScanBodies:        true,
						NormalizeE164:     s.eng.NormalizeE164,
					})
					if serr == nil && len(nmsg) == len(payload) {
						copy(payload, nmsg)
						if stats.URIsObfuscated+stats.DisplayMasked+stats.AuthUserMasked+stats.SDPLinesTouched > 0 {
							touched = true
							recordSIPStats(s.collector, stats)
							logVerboseEvents(s.opts, pkt.Seq, stats.Events)
							recomputeChecksums(pkt.Data, frame)
						}
					}
				}
			}
			if isDiameterPort(frame) || diameter.LooksLike(payload) {
				if diameter.LooksLike(payload) {
					msgLen := int(payload[1])<<16 | int(payload[2])<<8 | int(payload[3])
					if msgLen > 0 && msgLen <= len(payload) {
						nmsg, stats, serr := diameter.SanitizeMessage(pkt.Data, frame.Payload, diameter.SanitizeOptions{
							Profile:  s.diamProf,
							Action:   s.action,
							MaskChar: s.eng.MaskChar,
							Hasher:   s.eng.Hasher,
						})
						if serr != nil {
							if s.opts.Strict {
								return false, serr
							}
							atomic.AddUint64(&s.skipped, 1)
							s.collector.Warn("diameter_sanitize_errors", 1)
						} else if stats.AVPsMasked+stats.AVPsStripped+stats.AuthVectorsZeroed > 0 || stats.LengthRewrote {
							if stats.LengthRewrote && len(nmsg) != len(pkt.Data) {
								if rerr := replaceTCPPayload(pkt, frame, nmsg[frame.Payload:], s.opts.PreserveWireLen); rerr != nil {
									if s.opts.Strict {
										return false, rerr
									}
									atomic.AddUint64(&s.skipped, 1)
								} else {
									touched = true
									recordDiamStats(s.collector, stats)
									frame, _ = layers.Parse(pkt.Data, pkt.LinkType)
									recomputeChecksums(pkt.Data, frame)
								}
							} else {
								copy(pkt.Data, nmsg[:len(pkt.Data)])
								touched = true
								recordDiamStats(s.collector, stats)
								recomputeChecksums(pkt.Data, frame)
							}
						}
					}
				}
			}
		}
	}

	res := s.dctx.Analyze(pkt.Seq, pkt.Data, pkt.LinkType)
	if len(res.Fields) > 0 {
		var fields []transform.FieldRef
		for _, f := range res.Fields {
			if f.Layer == "sip" || f.Layer == "diameter" {
				continue
			}
			fields = append(fields, f)
		}
		if len(fields) > 0 {
			tres, applyErr := s.eng.Apply(pkt.Data, fields, s.action)
			if applyErr != nil {
				if s.opts.Strict {
					return false, applyErr
				}
				atomic.AddUint64(&s.skipped, 1)
				s.collector.Warn("transform_errors", 1)
			} else if tres.Transformed {
				touched = true
				for k, n := range tres.Kinds {
					s.collector.Add(k, uint64(n))
				}
				if res.Diam {
					s.collector.Add("diameter_messages_parsed", 1)
				}
				recomputeChecksums(pkt.Data, res.Frame)
			}
		}
	}

	if s.opts.AnonIPs && s.opts.CryptoPAn != nil && ok {
		if n := anonIPs(pkt.Data, frame, s.opts.CryptoPAn, s.collector); n > 0 {
			touched = true
		}
	}
	if s.opts.AnonMACs && ok {
		if n := anonMACs(pkt.Data, pkt.LinkType, s.opts.PreserveOUI, s.collector); n > 0 {
			touched = true
		}
	}
	return touched, nil
}

func (s *runState) applySnaplen(pkt *pcapio.Packet) {
	if s.opts.Snaplen > 0 && int(pkt.CapLen) > s.opts.Snaplen {
		pkt.Data = pkt.Data[:s.opts.Snaplen]
		pkt.CapLen = uint32(s.opts.Snaplen)
		if !s.opts.PreserveWireLen {
			pkt.WireLen = pkt.CapLen
		}
	}
}

func (s *runState) nextDispatchSeq() uint64 {
	s.dispatchSeq++
	return s.dispatchSeq
}
