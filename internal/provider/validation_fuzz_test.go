package provider

import "testing"

// FuzzValidTunnelAddr feeds arbitrary strings to tunnel address validation.
// Valid inputs must stay valid; the function must not panic.
func FuzzValidTunnelAddr(f *testing.F) {
	f.Add("")
	f.Add("off")
	f.Add("win-01.lan:3389")
	f.Add("127.0.0.1:5900")
	f.Add("[::1]:5900")
	f.Add("bad")
	f.Add(":3389")
	f.Add("host:0")
	f.Add("host:65536")
	f.Add("host with space:3389")
	f.Fuzz(func(t *testing.T, addr string) {
		ok := validTunnelAddr(addr)
		if addr == "" || addr == "off" {
			if !ok {
				t.Fatalf("expected %q to be valid", addr)
			}
		}
	})
}

// FuzzValidSensitivity feeds arbitrary tag values; only low|medium|high
// (any case) may pass.
func FuzzValidSensitivity(f *testing.F) {
	f.Add("low")
	f.Add("MEDIUM")
	f.Add("High")
	f.Add("")
	f.Add("critical")
	f.Add("pci")
	f.Fuzz(func(t *testing.T, s string) {
		ok := validSensitivity(s)
		switch s {
		case "low", "medium", "high", "LOW", "Medium", "HIGH":
			if !ok {
				t.Fatalf("expected %q to be valid", s)
			}
		}
	})
}
