package engine

import (
	"fmt"
	"strings"
	"testing"

	"github.com/nizartuanku/ruleforge/fwir"
	"github.com/nizartuanku/ruleforge/gen"
	"github.com/nizartuanku/ruleforge/parse"
)

const asaWideningObjects = `object-group service G-NEQ tcp
 port-object neq 23
object service S-SRC
 service tcp source eq 53 destination eq 8443
object service S-WEB
 service tcp destination eq 8080
object service S-NEQ
 service tcp destination neq 25
object-group service G-SRC
 service-object tcp source eq 20 destination eq 5000
object-group service G-NESTED
 group-object G-SRC
object-group service G-DNS tcp-udp
 port-object eq domain
object-group service G-MIX
 service-object tcp destination eq 80
 service-object udp destination eq 53
 service-object object S-WEB
object-group protocol TCPUDP
 protocol-object udp
 protocol-object tcp
object-group protocol VPN
 protocol-object esp
 protocol-object ah
object-group icmp-type G-ICMP
 icmp-object echo
time-range NIGHT
 periodic daily 22:00 to 23:00
`

func parseOneRule(t *testing.T, acl string) *fwir.Context {
	t.Helper()
	cfg, err := parse.Parse(fwir.VendorASA, []parse.Input{{Name: "a.cfg", Content: asaWideningObjects + "access-list OUT extended " + acl + "\n"}})
	if err != nil {
		t.Fatal(err)
	}
	x := &cfg.Contexts[0]
	if len(x.Rules) != 1 {
		t.Fatalf("%q: %d rules, unparsed %v", acl, len(x.Rules), x.Unparsed)
	}
	return x
}

// Either the converted rule matches exactly what the source did, or it says it
// does not. A wider rule that is reported as converted is the one outcome this
// tool must never produce, on any target.
func TestASARuleIsExactOrFlagged(t *testing.T) {
	targets := []string{fwir.VendorPANOS, fwir.VendorFortiGate, fwir.VendorCheckPoint, fwir.VendorFTD, fwir.VendorASA}
	for _, c := range []struct {
		acl, services string
		flagged       bool
	}{
		{"permit tcp any host 10.0.0.1 eq 443", "[tcp/443]", false},
		{"permit tcp any host 10.0.0.1 neq 80", "[tcp/1-79 tcp/81-65535]", false},
		{"permit tcp any host 10.0.0.1 neq 1", "[tcp/2-65535]", false},
		{"permit tcp any host 10.0.0.1 object-group G-NEQ", "[G-NEQ]", false},
		{"permit tcp any host 10.0.0.1 eq 443 log 6 interval 300 inactive", "[tcp/443]", false},
		{"permit tcp any eq 53 host 10.0.0.1", "[tcp]", true},
		{"permit udp any range 100 200 host 10.0.0.1 eq 53", "[udp/53]", true},
		{"permit icmp any host 10.0.0.1 echo", "[icmp]", true},
		{"permit icmp any host 10.0.0.1 object-group G-ICMP", "[icmp]", true},
		{"permit object S-NEQ any host 10.0.0.1", "[S-NEQ]", true},
		{"permit object-group G-SRC any host 10.0.0.1", "[G-SRC]", true},
		{"permit object-group G-NESTED any host 10.0.0.1", "[G-NESTED]", true},
		{"permit tcp any host 10.0.0.1 eq 443 time-range NIGHT", "[tcp/443]", true},
		// the protocol in front narrows a group that mixes protocols
		{"permit tcp any host 10.0.0.1 object-group G-DNS", "[tcp/53]", false},
		{"permit udp any host 10.0.0.1 object-group G-DNS", "[udp/53]", false},
		{"permit tcp any host 10.0.0.1 object-group G-MIX", "[tcp/80 S-WEB]", false},
		{"permit object-group G-DNS any host 10.0.0.1", "[G-DNS]", false},
		{"permit udp any host 10.0.0.1 object S-WEB", "[S-WEB]", true},
		{"permit udp any host 10.0.0.1 object-group G-NEQ", "[G-NEQ]", true},
		{"permit tcp any host 10.0.0.1 object-group NOPE", "[NOPE]", true},
		// a protocol group keeps its protocols and the port
		{"permit object-group TCPUDP any host 10.0.0.1 eq domain", "[udp/53 tcp/53]", false},
		{"permit object-group TCPUDP any host 10.0.0.1 neq 80", "[udp/1-79 udp/81-65535 tcp/1-79 tcp/81-65535]", false},
		{"permit object-group TCPUDP any host 10.0.0.1 object-group G-DNS", "[G-DNS]", false},
		{"permit object-group TCPUDP any host 10.0.0.1", "[udp tcp]", false},
		{"permit tcp any host 10.0.0.1 neq no-such-port", "[tcp-neq-no-such-port]", true},
	} {
		x := parseOneRule(t, c.acl)
		if got := fmt.Sprint(x.Rules[0].Services); got != c.services {
			t.Errorf("%q: services %s, want %s", c.acl, got, c.services)
		}
		for _, target := range targets {
			r, err := gen.Generate(target, x, nil)
			if err != nil {
				t.Fatal(err)
			}
			n := 0
			for _, it := range r.Items {
				if it.Category != "rule" {
					continue
				}
				n++
				// PAN-OS already marks every ICMP rule partial
				if flagged := it.Status != gen.StConverted; flagged != c.flagged {
					t.Errorf("%q to %s: status %s (%s), want flagged=%v", c.acl, target, it.Status, it.Detail, c.flagged)
				}
			}
			if n != len(x.Rules) {
				t.Errorf("%q to %s: %d rule items for %d rules", c.acl, target, n, len(x.Rules))
			}
		}
	}
}

// A service object with a source port loses it on Check Point and FTD. PAN-OS
// and FortiGate write it.
func TestSourcePortOfServiceObjectIsWrittenOrFlagged(t *testing.T) {
	x := parseOneRule(t, "permit object S-SRC any host 10.0.0.1")
	for _, target := range []string{fwir.VendorPANOS, fwir.VendorFortiGate, fwir.VendorCheckPoint, fwir.VendorFTD} {
		r, err := gen.Generate(target, x, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, it := range r.Items {
			if it.Category != "service" || it.Name != "S-SRC" {
				continue
			}
			if !strings.Contains(it.Output, "source-port 53") && it.Status == gen.StConverted {
				t.Errorf("%s: source port of S-SRC lost and reported as converted: %q", target, it.Output)
			}
		}
	}
}

// "permit tcp" is every TCP port. On PAN-OS it used to become "service any",
// which also allows UDP and everything else.
func TestPANOSPlainTCPIsNotEveryService(t *testing.T) {
	r, err := gen.Generate(fwir.VendorPANOS, parseOneRule(t, "permit tcp any host 10.0.0.1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, f := range r.Files {
		b.WriteString(f.Content)
	}
	if strings.Contains(b.String(), "rules OUT service any") || !strings.Contains(b.String(), "protocol tcp port 0-65535") {
		t.Errorf("TCP-only rule was widened:\n%s", b.String())
	}
}

// A tcp-udp group is two services. PAN-OS and Check Point used to write only the
// TCP one and report the group as converted.
func TestTCPUDPGroupKeepsBothProtocols(t *testing.T) {
	x := parseOneRule(t, "permit object-group G-DNS any host 10.0.0.1")
	for target, want := range map[string][]string{
		fwir.VendorPANOS:      {"protocol tcp port 53", "protocol udp port 53"},
		fwir.VendorCheckPoint: {"add service-tcp name \"RF_tcp_53\"", "add service-udp name \"RF_udp_53\""},
		fwir.VendorFortiGate:  {"set tcp-portrange 53", "set udp-portrange 53"},
	} {
		r, err := gen.Generate(target, x, nil)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for _, f := range r.Files {
			b.WriteString(f.Content)
		}
		for _, w := range want {
			if !strings.Contains(b.String(), w) {
				t.Errorf("%s: %q missing", target, w)
			}
		}
	}
}

// ESP, AH, GRE and SCTP must not turn into "all of IP". FortiGate wrote
// "set protocol IP" with no number, PAN-OS "service any", both as converted.
func TestIPProtocolRulesAreNotEveryProtocol(t *testing.T) {
	for _, c := range []struct{ acl, target, want, never string }{
		{"permit esp any host 10.0.0.1", fwir.VendorFortiGate, "set protocol-number 50", ""},
		{"permit object-group VPN any host 10.0.0.1", fwir.VendorFortiGate, "set protocol-number 51", ""},
		{"permit sctp any host 10.0.0.1 eq 5000", fwir.VendorFortiGate, "set sctp-portrange 5000", "set protocol IP\n    next"},
		{"permit esp any host 10.0.0.1", fwir.VendorCheckPoint, "ip-protocol 50 ", "ip-protocol esp"},
		{"permit gre any host 10.0.0.1", fwir.VendorPANOS, "rules OUT application [ gre ]", "rules OUT application any"},
		{"permit object-group VPN any host 10.0.0.1", fwir.VendorPANOS, "rules OUT application [ ipsec-esp ipsec-ah ]", "rules OUT application any"},
	} {
		r, err := gen.Generate(c.target, parseOneRule(t, c.acl), nil)
		if err != nil {
			t.Fatal(err)
		}
		var b strings.Builder
		for _, f := range r.Files {
			b.WriteString(f.Content)
		}
		if !strings.Contains(b.String(), c.want) || c.never != "" && strings.Contains(b.String(), c.never) {
			t.Errorf("%q to %s: want %q, never %q", c.acl, c.target, c.want, c.never)
		}
	}
}
