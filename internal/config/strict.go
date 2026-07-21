package config

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

var knownTopLevelKeys = map[string]bool{
	"version":  true,
	"engine":   true,
	"crypto":   true,
	"profiles": true,
}

var knownProtocolNames = map[string]bool{
	"sip":      true,
	"sdp":      true,
	"isup":     true,
	"diameter": true,
	"radius":   true,
	"gtp":      true,
	"rtp":      true,
	"rtcp":     true,
}

// Known fields under each protocols.* section (hard error if unknown).
var knownProtocolFields = map[string]map[string]bool{
	"sip": {
		"action": true, "mask_char": true, "preserve_domain": true, "preserve_call_id": true,
		"sanitize_charging": true, "hash_instance_ids": true, "scan_bodies": true,
		"scan_info_headers": true, "sanitize_geolocation": true, "sanitize_via_userinfo": true,
		"refold_headers": true, "target_headers": true,
	},
	"sdp": {
		"action": true, "strip_keys": true, "strip_phone_email": true,
	},
	"isup": {
		"action": true, "truncate_to_length": true, "parameter_codes": true,
	},
	"diameter": {
		"action": true, "mask_char": true, "allow_length_change": true, "preserve_nai_realm": true,
		"sanitize_location": true, "sanitize_topology": true, "strip_auth_vectors": true, "avps": true,
	},
	"radius": {
		"action": true, "attributes": true,
	},
	"gtp": {
		"action": true, "preserve_teid": true, "ie_types": true,
	},
	"rtp": {
		"action": true,
	},
	"rtcp": {
		"action": true,
	},
}

// validateSchemaNodes enforces §5 schema rules:
// unknown top-level keys → warnings; unknown keys under protocols.* → error.
func validateSchemaNodes(root *yaml.Node) (warnings []string, err error) {
	m := mappingRoot(root)
	if m == nil {
		return nil, fmt.Errorf("config root must be a mapping")
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		key := m.Content[i].Value
		if !knownTopLevelKeys[key] {
			warnings = append(warnings, fmt.Sprintf("unknown top-level key %q (ignored)", key))
		}
	}
	profiles := mapChild(m, "profiles")
	if profiles == nil || profiles.Kind != yaml.SequenceNode {
		return warnings, nil
	}
	for pi, p := range profiles.Content {
		if p.Kind != yaml.MappingNode {
			continue
		}
		protocols := mapChild(p, "protocols")
		if protocols == nil {
			continue
		}
		if err := validateProtocolsMapping(protocols, pi); err != nil {
			return warnings, err
		}
	}
	return warnings, nil
}

func validateProtocolsMapping(protocols *yaml.Node, profileIndex int) error {
	if protocols.Kind != yaml.MappingNode {
		return fmt.Errorf("profile[%d]: protocols must be a mapping", profileIndex)
	}
	for i := 0; i+1 < len(protocols.Content); i += 2 {
		name := protocols.Content[i].Value
		val := protocols.Content[i+1]
		if !knownProtocolNames[name] {
			return fmt.Errorf("unknown protocols.%s key (profile[%d])", name, profileIndex)
		}
		fields := knownProtocolFields[name]
		if fields == nil || val.Kind != yaml.MappingNode {
			continue
		}
		for j := 0; j+1 < len(val.Content); j += 2 {
			fk := val.Content[j].Value
			if !fields[fk] {
				return fmt.Errorf("unknown protocols.%s.%s key (profile[%d])", name, fk, profileIndex)
			}
		}
	}
	return nil
}

func mappingRoot(root *yaml.Node) *yaml.Node {
	if root == nil {
		return nil
	}
	if root.Kind == yaml.DocumentNode && len(root.Content) > 0 {
		return mappingRoot(root.Content[0])
	}
	if root.Kind == yaml.MappingNode {
		return root
	}
	return nil
}

func mapChild(m *yaml.Node, key string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}
