package config_test

import (
	"path/filepath"
	"runtime"
	"testing"

	"github.com/deeproot/cpni-strip/internal/config"
)

func TestLoadExampleConfig(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	root := filepath.Join(filepath.Dir(file), "..", "..")
	cfg, err := config.Load(filepath.Join(root, "configs", "config.v2.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	p, err := cfg.ProfileByName("telecom-carrier-compliance")
	if err != nil {
		t.Fatal(err)
	}
	if p.Protocols.SIP == nil || p.Protocols.Diameter == nil {
		t.Fatal("expected sip and diameter profiles")
	}
}
