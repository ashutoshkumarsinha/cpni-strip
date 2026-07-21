package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

const SchemaVersion = "2.0"

// File is the root config.v2.yaml document.
type File struct {
	Version  string    `yaml:"version"`
	Engine   Engine    `yaml:"engine"`
	Crypto   Crypto    `yaml:"crypto"`
	Profiles []Profile `yaml:"profiles"`
}

type Engine struct {
	Threads              int   `yaml:"threads"`
	BufferSizeMB         int   `yaml:"buffer_size_mb"`
	FailOnMalformed      bool  `yaml:"fail_on_malformed"`
	MaxReassemblyBytes   int64 `yaml:"max_reassembly_bytes"`
	SessionTTLSecs       int   `yaml:"session_ttl_secs"`
	ReorderWindowPackets int   `yaml:"reorder_window_packets"`
}

type Crypto struct {
	PepperSaltPath   string           `yaml:"pepper_salt_path"`
	RadiusSecretPath string           `yaml:"radius_secret_path"`
	IPAnonymization  IPAnonymization  `yaml:"ip_anonymization"`
	MACAnonymization MACAnonymization `yaml:"mac_anonymization"`
}

type IPAnonymization struct {
	Enabled         bool     `yaml:"enabled"`
	PreserveSubnets []string `yaml:"preserve_subnets"`
}

type MACAnonymization struct {
	Enabled     bool `yaml:"enabled"`
	PreserveOUI bool `yaml:"preserve_oui"`
}

type Profile struct {
	Name          string           `yaml:"name"`
	NormalizeE164 bool             `yaml:"normalize_e164"`
	Protocols     ProtocolProfiles `yaml:"protocols"`
}

type ProtocolProfiles struct {
	SIP      *SIPProfile      `yaml:"sip"`
	SDP      *SDPProfile      `yaml:"sdp"`
	ISUP     *ISUPProfile     `yaml:"isup"`
	Diameter *DiameterProfile `yaml:"diameter"`
	RADIUS   *RADIUSProfile   `yaml:"radius"`
	GTP      *GTPProfile      `yaml:"gtp"`
	RTP      *RTPProfile      `yaml:"rtp"`
	RTCP     *RTCPProfile     `yaml:"rtcp"`
}

type SIPProfile struct {
	Action              string   `yaml:"action"`
	MaskChar            string   `yaml:"mask_char"`
	PreserveDomain      bool     `yaml:"preserve_domain"`
	PreserveCallID      bool     `yaml:"preserve_call_id"`
	SanitizeCharging    bool     `yaml:"sanitize_charging"`
	HashInstanceIDs     bool     `yaml:"hash_instance_ids"`
	ScanBodies          bool     `yaml:"scan_bodies"`
	ScanInfoHeaders     bool     `yaml:"scan_info_headers"`
	SanitizeGeolocation bool     `yaml:"sanitize_geolocation"`
	SanitizeViaUserinfo bool     `yaml:"sanitize_via_userinfo"`
	RefoldHeaders       bool     `yaml:"refold_headers"`
	TargetHeaders       []string `yaml:"target_headers"`
}

type SDPProfile struct {
	Action          string `yaml:"action"`
	StripKeys       bool   `yaml:"strip_keys"`
	StripPhoneEmail bool   `yaml:"strip_phone_email"`
}

type ISUPProfile struct {
	Action           string `yaml:"action"`
	TruncateToLength int    `yaml:"truncate_to_length"`
	ParameterCodes   []int  `yaml:"parameter_codes"`
}

type DiameterProfile struct {
	Action            string   `yaml:"action"`
	MaskChar          string   `yaml:"mask_char"`
	AllowLengthChange bool     `yaml:"allow_length_change"`
	PreserveNAIRealm  bool     `yaml:"preserve_nai_realm"`
	SanitizeLocation  bool     `yaml:"sanitize_location"`
	SanitizeTopology  bool     `yaml:"sanitize_topology"`
	StripAuthVectors  bool     `yaml:"strip_auth_vectors"`
	AVPs              []string `yaml:"avps"`
}

type RADIUSProfile struct {
	Action     string `yaml:"action"`
	Attributes []int  `yaml:"attributes"`
}

type GTPProfile struct {
	Action       string   `yaml:"action"`
	PreserveTEID bool     `yaml:"preserve_teid"`
	IETypes      []string `yaml:"ie_types"`
}

type RTPProfile struct {
	Action string `yaml:"action"`
}

type RTCPProfile struct {
	Action string `yaml:"action"`
}

// Mode is the global fallback transform strategy.
type Mode string

const (
	ModeStrip Mode = "strip"
	ModeMask  Mode = "mask"
	ModeHash  Mode = "hash"
)

func (m Mode) Valid() bool {
	switch m {
	case ModeStrip, ModeMask, ModeHash:
		return true
	default:
		return false
	}
}

// DefaultEngine returns sensible engine defaults from the spec.
func DefaultEngine() Engine {
	return Engine{
		Threads:              0, // 0 → runtime.NumCPU()
		BufferSizeMB:         128,
		FailOnMalformed:      false,
		MaxReassemblyBytes:   64 << 20,
		SessionTTLSecs:       300,
		ReorderWindowPackets: 16384,
	}
}

// Load reads and validates a config.v2.yaml file.
// Warnings are non-fatal schema notes (e.g. unknown top-level keys).
func Load(path string) (cfg *File, warnings []string, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("read config: %w", err)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, nil, fmt.Errorf("parse config: %w", err)
	}
	warnings, err = validateSchemaNodes(&root)
	if err != nil {
		return nil, warnings, fmt.Errorf("config schema: %w", err)
	}
	var f File
	if err := root.Decode(&f); err != nil {
		return nil, warnings, fmt.Errorf("parse config: %w", err)
	}
	if err := f.Validate(); err != nil {
		return nil, warnings, err
	}
	return &f, warnings, nil
}

func (f *File) Validate() error {
	if f.Version != SchemaVersion {
		return fmt.Errorf("unsupported config version %q (want %q)", f.Version, SchemaVersion)
	}
	if f.Engine.BufferSizeMB == 0 {
		f.Engine = mergeEngine(DefaultEngine(), f.Engine)
	}
	names := map[string]struct{}{}
	for _, p := range f.Profiles {
		if p.Name == "" {
			return fmt.Errorf("profile with empty name")
		}
		if _, ok := names[p.Name]; ok {
			return fmt.Errorf("duplicate profile name %q", p.Name)
		}
		names[p.Name] = struct{}{}
		if err := validateAction(p.Protocols.SIP); err != nil {
			return fmt.Errorf("profile %q sip: %w", p.Name, err)
		}
		if err := validateAction(p.Protocols.Diameter); err != nil {
			return fmt.Errorf("profile %q diameter: %w", p.Name, err)
		}
	}
	return nil
}

type actioner interface {
	getAction() string
}

func (s *SIPProfile) getAction() string {
	if s == nil {
		return ""
	}
	return s.Action
}
func (d *DiameterProfile) getAction() string {
	if d == nil {
		return ""
	}
	return d.Action
}

func validateAction(a actioner) error {
	if a == nil {
		return nil
	}
	act := a.getAction()
	if act == "" {
		return nil
	}
	if !Mode(act).Valid() && act != "strip_payload" && act != "sanitize_sdes" {
		return fmt.Errorf("invalid action %q", act)
	}
	return nil
}

func mergeEngine(def, over Engine) Engine {
	if over.Threads != 0 {
		def.Threads = over.Threads
	}
	if over.BufferSizeMB != 0 {
		def.BufferSizeMB = over.BufferSizeMB
	}
	def.FailOnMalformed = over.FailOnMalformed
	if over.MaxReassemblyBytes != 0 {
		def.MaxReassemblyBytes = over.MaxReassemblyBytes
	}
	if over.SessionTTLSecs != 0 {
		def.SessionTTLSecs = over.SessionTTLSecs
	}
	if over.ReorderWindowPackets != 0 {
		def.ReorderWindowPackets = over.ReorderWindowPackets
	}
	return def
}

// ProfileByName returns a named profile or an error.
func (f *File) ProfileByName(name string) (*Profile, error) {
	for i := range f.Profiles {
		if f.Profiles[i].Name == name {
			return &f.Profiles[i], nil
		}
	}
	return nil, fmt.Errorf("unknown profile %q", name)
}
