package spf

import (
	"testing"

	"github.com/miekg/dns"
)

func TestFromSpfString(t *testing.T) {
	tests := []struct {
		name           string
		spfString      *string
		domain         string
		wantVersion    string
		wantAllString  string
		wantMechanisms int
	}{
		{
			name:           "nil SPF string",
			spfString:      nil,
			domain:         "example.com",
			wantVersion:    "",
			wantAllString:  "",
			wantMechanisms: 0,
		},
		{
			name:           "basic SPF with -all",
			spfString:      stringPtr("v=spf1 mx -all"),
			domain:         "example.com",
			wantVersion:    "v=spf1",
			wantAllString:  "-all",
			wantMechanisms: 2,
		},
		{
			name:           "SPF with ~all",
			spfString:      stringPtr("v=spf1 ip4:192.168.1.0/24 ~all"),
			domain:         "example.com",
			wantVersion:    "v=spf1",
			wantAllString:  "~all",
			wantMechanisms: 2,
		},
		{
			name:           "SPF with +all",
			spfString:      stringPtr("v=spf1 +all"),
			domain:         "example.com",
			wantVersion:    "v=spf1",
			wantAllString:  "+all",
			wantMechanisms: 1,
		},
		{
			name:           "SPF with include",
			spfString:      stringPtr("v=spf1 include:_spf.google.com -all"),
			domain:         "example.com",
			wantVersion:    "v=spf1",
			wantAllString:  "-all",
			wantMechanisms: 2,
		},
		{
			name:           "complex SPF record",
			spfString:      stringPtr("v=spf1 mx a ip4:192.168.1.0/24 include:_spf.google.com -all"),
			domain:         "example.com",
			wantVersion:    "v=spf1",
			wantAllString:  "-all",
			wantMechanisms: 5,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := FromSpfString(tt.spfString, tt.domain)
			if err != nil {
				t.Fatalf("FromSpfString() error = %v", err)
			}
			if got.Domain != tt.domain {
				t.Errorf("Domain = %v, want %v", got.Domain, tt.domain)
			}
			if got.Version != tt.wantVersion {
				t.Errorf("Version = %v, want %v", got.Version, tt.wantVersion)
			}
			if got.AllString != tt.wantAllString {
				t.Errorf("AllString = %v, want %v", got.AllString, tt.wantAllString)
			}
			if len(got.Mechanisms) != tt.wantMechanisms {
				t.Errorf("len(Mechanisms) = %v, want %v", len(got.Mechanisms), tt.wantMechanisms)
			}
		})
	}
}

func TestExtractMechanisms(t *testing.T) {
	tests := []struct {
		name      string
		spfString string
		want      []string
	}{
		{
			name:      "basic mechanisms",
			spfString: "v=spf1 mx a -all",
			want:      []string{"mx ", "a ", "-all"},
		},
		{
			name:      "ip4 and ip6",
			spfString: "v=spf1 ip4:192.168.1.0/24 ip6:2001:db8::/32 -all",
			want:      []string{"ip4:192.168.1.0/24 ", "ip6:2001:db8::/32 ", "-all"},
		},
		{
			name:      "include mechanism",
			spfString: "v=spf1 include:_spf.google.com -all",
			want:      []string{"include:_spf.google.com ", "-all"},
		},
		{
			name:      "redirect mechanism",
			spfString: "v=spf1 redirect=_spf.example.com",
			want:      []string{"redirect=_spf.example.com"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractMechanisms(tt.spfString)
			if len(got) != len(tt.want) {
				t.Errorf("extractMechanisms() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestExtractVersion(t *testing.T) {
	tests := []struct {
		name      string
		spfString string
		want      string
	}{
		{
			name:      "spf1",
			spfString: "v=spf1 mx -all",
			want:      "v=spf1",
		},
		{
			name:      "no version",
			spfString: "mx -all",
			want:      "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractVersion(tt.spfString)
			if got != tt.want {
				t.Errorf("extractVersion() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestExtractAllMechanism(t *testing.T) {
	tests := []struct {
		name       string
		mechanisms []string
		want       string
	}{
		{
			name:       "strict all",
			mechanisms: []string{"mx ", "a ", "-all"},
			want:       "-all",
		},
		{
			name:       "softfail all",
			mechanisms: []string{"mx ", "~all"},
			want:       "~all",
		},
		{
			name:       "neutral all",
			mechanisms: []string{"mx ", "?all"},
			want:       "?all",
		},
		{
			name:       "pass all",
			mechanisms: []string{"mx ", "+all"},
			want:       "+all",
		},
		{
			name:       "plain all",
			mechanisms: []string{"mx ", "all"},
			want:       "all",
		},
		{
			name:       "no all mechanism",
			mechanisms: []string{"mx ", "a "},
			want:       "",
		},
		{
			name:       "substring all should not match",
			mechanisms: []string{"mx ", "fallback ", "call "},
			want:       "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := extractAllMechanism(tt.mechanisms)
			if got != tt.want {
				t.Errorf("extractAllMechanism() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestIsAllMechanismStrong(t *testing.T) {
	tests := []struct {
		name      string
		allString string
		want      bool
	}{
		{
			name:      "strict fail is strong",
			allString: "-all",
			want:      true,
		},
		{
			name:      "softfail is strong",
			allString: "~all",
			want:      true,
		},
		{
			name:      "pass is weak",
			allString: "+all",
			want:      false,
		},
		{
			name:      "neutral is weak",
			allString: "?all",
			want:      false,
		},
		{
			name:      "plain all is weak",
			allString: "all",
			want:      false,
		},
		{
			name:      "empty is weak",
			allString: "",
			want:      false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spf := &SpfRecord{AllString: tt.allString}
			got := spf.IsAllMechanismStrong()
			if got != tt.want {
				t.Errorf("IsAllMechanismStrong() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGetRedirectDomain(t *testing.T) {
	tests := []struct {
		name       string
		mechanisms []string
		want       string
	}{
		{
			name:       "redirect present",
			mechanisms: []string{"mx ", "redirect=_spf.example.com"},
			want:       "_spf.example.com",
		},
		{
			name:       "no redirect",
			mechanisms: []string{"mx ", "-all"},
			want:       "",
		},
		{
			name:       "empty mechanisms",
			mechanisms: []string{},
			want:       "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spf := &SpfRecord{Mechanisms: tt.mechanisms}
			got := spf.GetRedirectDomain()
			if got != tt.want {
				t.Errorf("GetRedirectDomain() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGetIncludeDomains(t *testing.T) {
	tests := []struct {
		name       string
		mechanisms []string
		want       []string
	}{
		{
			name:       "single include",
			mechanisms: []string{"include:_spf.google.com ", "-all"},
			want:       []string{"_spf.google.com"},
		},
		{
			name:       "multiple includes",
			mechanisms: []string{"include:_spf.google.com ", "include:_spf.microsoft.com ", "-all"},
			want:       []string{"_spf.google.com", "_spf.microsoft.com"},
		},
		{
			name:       "no includes",
			mechanisms: []string{"mx ", "-all"},
			want:       []string{},
		},
		{
			name:       "empty mechanisms",
			mechanisms: []string{},
			want:       []string{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spf := &SpfRecord{Mechanisms: tt.mechanisms}
			got := spf.GetIncludeDomains()
			if len(got) != len(tt.want) {
				t.Errorf("GetIncludeDomains() = %v, want %v", got, tt.want)
				return
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("GetIncludeDomains()[%d] = %v, want %v", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestFindSpfStringFromAnswers(t *testing.T) {
	tests := []struct {
		name    string
		answers []dns.RR
		want    *string
	}{
		{
			name: "SPF found",
			answers: []dns.RR{
				&dns.TXT{
					Txt: []string{"v=spf1 mx -all"},
				},
			},
			want: stringPtr("v=spf1 mx -all"),
		},
		{
			name: "multi-part TXT record",
			answers: []dns.RR{
				&dns.TXT{
					Txt: []string{"v=spf1 include:_spf.google.com ", "include:_spf.microsoft.com -all"},
				},
			},
			want: stringPtr("v=spf1 include:_spf.google.com include:_spf.microsoft.com -all"),
		},
		{
			name: "no SPF record",
			answers: []dns.RR{
				&dns.TXT{
					Txt: []string{"some other TXT record"},
				},
			},
			want: nil,
		},
		{
			name:    "empty answers",
			answers: []dns.RR{},
			want:    nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := findSpfStringFromAnswers(tt.answers)
			if tt.want == nil && got != nil {
				t.Errorf("findSpfStringFromAnswers() = %v, want nil", *got)
			} else if tt.want != nil && got == nil {
				t.Errorf("findSpfStringFromAnswers() = nil, want %v", *tt.want)
			} else if tt.want != nil && got != nil && *got != *tt.want {
				t.Errorf("findSpfStringFromAnswers() = %v, want %v", *got, *tt.want)
			}
		})
	}
}

func TestGetIncludeRecords_RecursionLimit(t *testing.T) {
	tests := []struct {
		name           string
		recursionDepth int8
		wantEmpty      bool
	}{
		{
			name:           "below limit",
			recursionDepth: 5,
			wantEmpty:      false,
		},
		{
			name:           "at limit",
			recursionDepth: 10,
			wantEmpty:      true,
		},
		{
			name:           "above limit",
			recursionDepth: 15,
			wantEmpty:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spf := &SpfRecord{
				RecursionDepth: tt.recursionDepth,
				Mechanisms:     []string{"include:example.com ", "-all"},
			}
			got, err := spf.GetIncludeRecords("8.8.8.8:53")
			if err != nil {
				t.Fatalf("GetIncludeRecords() error = %v", err)
			}
			if tt.wantEmpty && len(got) != 0 {
				t.Errorf("GetIncludeRecords() returned %d records, want 0 (recursion limit)", len(got))
			}
		})
	}
}

// Helper function to create string pointers
func stringPtr(s string) *string {
	return &s
}
