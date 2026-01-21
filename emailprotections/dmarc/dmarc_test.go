package dmarc

import (
	"testing"
)

func TestFromDmarcString(t *testing.T) {
	tests := []struct {
		name        string
		dmarcString string
		domain      string
		wantPolicy  string
		wantVersion string
		wantPct     *int
		wantErr     bool
	}{
		{
			name:        "Basic valid DMARC",
			dmarcString: "v=DMARC1; p=reject; rua=mailto:admin@example.com",
			domain:      "example.com",
			wantPolicy:  "reject",
			wantVersion: "DMARC1",
			wantErr:     false,
		},
		{
			name:        "DMARC with pct",
			dmarcString: "v=DMARC1; p=quarantine; pct=50",
			domain:      "example.com",
			wantPolicy:  "quarantine",
			wantVersion: "DMARC1",
			wantPct:     intPtr(50),
			wantErr:     false,
		},
		{
			name:        "DMARC with subdomain policy and alignment",
			dmarcString: "v=DMARC1; p=none; sp=reject; aspf=r; adkim=s",
			domain:      "example.com",
			wantPolicy:  "none",
			wantVersion: "DMARC1",
			wantErr:     false,
		},
		{
			name:        "Invalid pct value",
			dmarcString: "v=DMARC1; p=none; pct=abc",
			domain:      "example.com",
			wantErr:     true,
		},
		{
			name:        "Nil DMARC string",
			dmarcString: "",
			domain:      "example.com",
			wantPolicy:  "",
			wantErr:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var s *string
			if tt.dmarcString != "" {
				s = &tt.dmarcString
			}
			got, err := FromDmarcString(s, tt.domain)
			if (err != nil) != tt.wantErr {
				t.Errorf("FromDmarcString() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr {
				if got.Policy != tt.wantPolicy {
					t.Errorf("FromDmarcString() got.Policy = %v, want %v", got.Policy, tt.wantPolicy)
				}
				if got.Version != tt.wantVersion {
					t.Errorf("FromDmarcString() got.Version = %v, want %v", got.Version, tt.wantVersion)
				}
				if tt.wantPct != nil {
					if got.Percent == nil || *got.Percent != *tt.wantPct {
						t.Errorf("FromDmarcString() got.Percent = %v, want %v", got.Percent, *tt.wantPct)
					}
				}
			}
		})
	}
}

func TestIsSubdomainPolicyStrong(t *testing.T) {
	tests := []struct {
		name     string
		sp       string
		isStrong bool
	}{
		{"reject is strong", "reject", true},
		{"quarantine is strong", "quarantine", true},
		{"none is weak", "none", false},
		{"empty is weak", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := &DmarcRecord{SubdomainPolicy: tt.sp}
			if got := d.IsSubdomainPolicyStrong(); got != tt.isStrong {
				t.Errorf("IsSubdomainPolicyStrong() = %v, want %v", got, tt.isStrong)
			}
		})
	}
}

func intPtr(i int) *int {
	return &i
}
