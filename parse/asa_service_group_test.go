package parse

import (
	"fmt"
	"testing"
)

// The most common way to write an ASA rule puts a service object-group (or a
// service object) after the destination. The group is what limits the ports:
// dropping it turns "mail ports" into "every TCP port".
func TestASAServiceGroupAfterDestinationIsKept(t *testing.T) {
	cfg := `object network SRV
 host 172.20.10.21
object-group service G-MAIL tcp
 port-object eq 25
 port-object eq 587
object service S-8443
 service tcp destination eq 8443
access-list OUT extended permit tcp any object SRV object-group G-MAIL
access-list OUT extended permit tcp any host 172.20.10.21 object-group G-MAIL log
access-list OUT extended permit tcp any object SRV object S-8443 inactive
access-list OUT extended permit tcp any object SRV eq 22
access-list OUT extended permit tcp any object SRV
`
	c, err := Parse("cisco-asa", []Input{{Name: "a.cfg", Content: cfg}})
	if err != nil {
		t.Fatal(err)
	}
	rules := c.Contexts[0].Rules
	want := []string{"[G-MAIL]", "[G-MAIL]", "[S-8443]", "[tcp/22]", "[tcp]"}
	if len(rules) != len(want) {
		t.Fatalf("%d rules, want %d", len(rules), len(want))
	}
	for i, w := range want {
		if got := fmt.Sprint(rules[i].Services); got != w {
			t.Errorf("rule %d services = %s, want %s", i+1, got, w)
		}
	}
	if !rules[1].Log {
		t.Error("rule 2: the log keyword after the group was lost")
	}
	if rules[2].Enabled {
		t.Error("rule 3: the inactive keyword after the object was lost")
	}
}
