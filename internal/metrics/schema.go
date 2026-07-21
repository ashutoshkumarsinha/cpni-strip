package metrics

// Canonical sanitization / warning keys from cpni-strip.md §6.2.
// Emit zeros for missing keys so audit consumers see a stable schema.
var KnownSanitizationKeys = []string{
	"sip_messages_parsed",
	"sip_uris_obfuscated",
	"sip_headers_touched",
	"sip_display_names_masked",
	"sip_auth_usernames_masked",
	"sip_bodies_scanned",
	"diameter_messages_parsed",
	"diameter_avps_masked",
	"diameter_avps_stripped",
	"diameter_auth_vectors_zeroed",
	"diameter_grouped_walks",
	"isup_parameters_masked",
	"radius_attributes_dropped",
	"gtp_ies_masked",
	"rtp_payload_bytes_stripped",
	"rtcp_sdes_zeroed",
	"ips_anonymized",
	"macs_anonymized",
	"pcapng_secrets_blocks_dropped",
}

var KnownWarningKeys = []string{
	"reassembly_budget_exceeded",
	"unreassembled_fragments",
	"bad_input_checksums",
}

// EnsureSchema fills nil maps and zero-fills known §6.2 counter keys.
func (c *Counters) EnsureSchema() {
	if c.Sanitization == nil {
		c.Sanitization = map[string]uint64{}
	}
	if c.Warnings == nil {
		c.Warnings = map[string]uint64{}
	}
	for _, k := range KnownSanitizationKeys {
		if _, ok := c.Sanitization[k]; !ok {
			c.Sanitization[k] = 0
		}
	}
	for _, k := range KnownWarningKeys {
		if _, ok := c.Warnings[k]; !ok {
			c.Warnings[k] = 0
		}
	}
}

// RequiredReportKeys are top-level JSON fields T8.1 expects.
var RequiredReportKeys = []string{
	"timestamp",
	"tool_version",
	"status",
	"input",
	"output",
	"mode",
	"metrics",
	"execution_duration_ms",
}
