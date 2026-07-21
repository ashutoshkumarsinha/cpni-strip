package config_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/deeproot/cpni-strip/internal/config"
)

// T8.2 — Unknown protocols.foo key → hard error.
func TestLoad_UnknownProtocolKey(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "bad.yaml")
	body := `version: "2.0"
profiles:
  - name: test
    protocols:
      foo:
        action: mask
      sip:
        action: mask
`
	if err := os.WriteFile(cfgPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := config.Load(cfgPath)
	if err == nil {
		t.Fatal("expected error for unknown protocols.foo")
	}
	if !strings.Contains(err.Error(), "protocols.foo") {
		t.Fatalf("err=%v want protocols.foo", err)
	}
}

func TestLoad_UnknownProtocolField(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "bad.yaml")
	body := `version: "2.0"
profiles:
  - name: test
    protocols:
      sip:
        action: mask
        not_a_real_field: true
`
	if err := os.WriteFile(cfgPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, err := config.Load(cfgPath)
	if err == nil {
		t.Fatal("expected error for unknown sip field")
	}
	if !strings.Contains(err.Error(), "protocols.sip.not_a_real_field") {
		t.Fatalf("err=%v", err)
	}
}

func TestLoad_UnknownTopLevel_Warns(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "warn.yaml")
	body := `version: "2.0"
experimental_flag: true
profiles:
  - name: test
    protocols:
      sip:
        action: mask
`
	if err := os.WriteFile(cfgPath, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, warnings, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if cfg == nil {
		t.Fatal("nil cfg")
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "experimental_flag") {
		t.Fatalf("warnings=%v", warnings)
	}
}
