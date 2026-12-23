package engine

import (
	"strings"
	"testing"

	"github.com/nizartuanku/ruleforge/fwir"
	"github.com/nizartuanku/ruleforge/gen"
	"github.com/nizartuanku/ruleforge/parse"
)

const asaServiceGroupRule = `object network SRV
 host 172.20.10.21
object-group service G-MAIL tcp
 port-object eq 25
 port-object eq 587
access-list OUT extended permit tcp any object SRV object-group G-MAIL
`

func convertASA(t *testing.T, target string) string {
	t.Helper()
	cfg, err := parse.Parse(fwir.VendorASA, []parse.Input{{Name: "a.cfg", Content: asaServiceGroupRule}})
	if err != nil {
		t.Fatal(err)
	}
	r, err := gen.Generate(target, &cfg.Contexts[0], nil)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, f := range r.Files {
		b.WriteString(f.Content)
	}
	return b.String()
}

// A rule limited by a service group must stay limited in the target config.
func TestASAServiceGroupSurvivesConversion(t *testing.T) {
	pan := convertASA(t, fwir.VendorPANOS)
	if !strings.Contains(pan, "rules OUT service [ G-MAIL ]") {
		t.Errorf("PAN-OS rule does not use the service group:\n%s", pan)
	}
	fgt := convertASA(t, fwir.VendorFortiGate)
	if !strings.Contains(fgt, `set service "G-MAIL"`) {
		t.Errorf("FortiGate rule does not use the service group:\n%s", fgt)
	}
	if !strings.Contains(fgt, `set member "RF-tcp-25" "RF-tcp-587"`) {
		t.Errorf("FortiGate service group lost its members:\n%s", fgt)
	}
}
