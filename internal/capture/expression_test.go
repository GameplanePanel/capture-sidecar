package capture

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/bpf"
)

// filterPacket is one packet of the set the filters below run on.
type filterPacket struct {
	name  string
	frame []byte
}

func etherFrame(etherType uint16, payload []byte) []byte {
	frame := []byte{6, 7, 8, 9, 10, 11, 0, 1, 2, 3, 4, 5}
	frame = binary.BigEndian.AppendUint16(frame, etherType)
	return append(frame, payload...)
}

func transportPayload(src, dst uint16) []byte {
	payload := binary.BigEndian.AppendUint16(nil, src)
	payload = binary.BigEndian.AppendUint16(payload, dst)
	return append(payload, make([]byte, 20)...)
}

// ipFrame builds an IPv4 or IPv6 frame, depending on src. options is the
// number of 32-bit IPv4 option words and fragment the IPv4 flags and offset.
func ipFrame(proto byte, src, dst string, options int, fragment uint16, payload []byte) []byte {
	from, to := netip.MustParseAddr(src), netip.MustParseAddr(dst)
	if from.Is6() {
		header := make([]byte, 8, 40)
		header[0], header[6] = 0x60, proto
		header = append(append(header, from.AsSlice()...), to.AsSlice()...)
		return etherFrame(0x86dd, append(header, payload...))
	}
	header := make([]byte, 20+4*options)
	header[0], header[9] = byte(0x45+options), proto
	binary.BigEndian.PutUint16(header[6:], fragment)
	copy(header[12:], from.AsSlice())
	copy(header[16:], to.AsSlice())
	return etherFrame(0x0800, append(header, payload...))
}

func filterPackets() []filterPacket {
	const (
		player, server   = "1.2.3.4", "10.0.0.1"
		player6, server6 = "2001:db8::1", "2001:db8:1::5"
	)
	arp := make([]byte, 28)
	copy(arp[14:], netip.MustParseAddr(player).AsSlice())
	copy(arp[24:], netip.MustParseAddr(server).AsSlice())
	return []filterPacket{
		{"game", ipFrame(6, player, server, 0, 0, transportPayload(40000, 25565))},
		{"game-reply", ipFrame(6, server, player, 0, 0, transportPayload(25565, 40000))},
		{"game-other", ipFrame(6, "9.9.9.9", server, 0, 0, transportPayload(40000, 25565))},
		{"game-options", ipFrame(6, "9.9.9.9", server, 2, 0, transportPayload(40000, 25565))},
		{"game-fragment", ipFrame(6, "9.9.9.9", server, 0, 0x00b9, transportPayload(40000, 25565))},
		{"game6", ipFrame(6, player6, server6, 0, 0, transportPayload(40000, 25565))},
		{"rcon", ipFrame(6, player, server, 0, 0, transportPayload(40000, 25575))},
		{"dns", ipFrame(17, server, "9.9.9.9", 0, 0, transportPayload(40000, 53))},
		{"dns6", ipFrame(17, server6, player6, 0, 0, transportPayload(40000, 53))},
		{"voice", ipFrame(17, player, server, 0, 0, transportPayload(9999, 9999))},
		{"icmp", ipFrame(1, player, server, 0, 0, make([]byte, 24))},
		{"arp", etherFrame(0x0806, arp)},
	}
}

// TestCompileFilterRecordsExactlyWhatItSays runs filters on a fixed set of
// packets. The expected lists follow pcap-filter(7).
func TestCompileFilterRecordsExactlyWhatItSays(t *testing.T) {
	packets := filterPackets()
	tests := []struct{ expr, want string }{
		// Exclusions.
		{"tcp and not (port 25575 or port 8443)", "game game-reply game-other game-options game-fragment game6"},
		{"not (port 53)", "game game-reply game-other game-options game-fragment game6 rcon voice icmp arp"},
		{"!udp", "game game-reply game-other game-options game-fragment game6 rcon icmp arp"},
		{"not not udp", "dns dns6 voice"},
		{"udp and not port 53", "voice"},
		{"not udp and port 25575", "rcon"},
		{"tcp and port 25565 and not host 1.2.3.4", "game-other game-options game6"},
		{"not (tcp or udp)", "icmp arp"},

		// Symbolic operators.
		{"tcp port 25565 && host 1.2.3.4", "game game-reply"},
		{"tcp port 25575 || udp port 9999", "rcon voice"},
		{"tcp&&!(port 25565||port 25575)", "game-fragment"},

		// "and" and "or" group from the left.
		{"host 1.2.3.4 and tcp or udp port 53", "game game-reply rcon dns dns6"},
		{"udp port 9999 or tcp and host 1.2.3.4", "game game-reply rcon voice"},
		{"udp port 53 or tcp and host 1.2.3.4", "game game-reply rcon"},
		{"udp port 53 or (tcp and host 1.2.3.4)", "game game-reply rcon dns dns6"},

		// A bare value inherits the qualifiers before it.
		{"tcp dst port 25565 or 25575", "game game-other game-options game6 rcon"},
		{"port 53 or (9999 or 25575)", "rcon dns dns6 voice"},
		{"not host 1.2.3.4 and 10.0.0.1", "game-other game-options game-fragment dns"},

		// Single conditions.
		{"tcp", "game game-reply game-other game-options game-fragment game6 rcon"},
		{"ip6", "game6 dns6"},
		{"arp", "arp"},
		{"src port 25565", "game-reply"},
		{"src or dst port 9999", "voice"},
		{"src and dst port 9999", "voice"},
		{"src and dst port 25565", ""},
		{"src 1.2.3.4", "game rcon voice icmp arp"},
		{"ip dst host 1.2.3.4", "game-reply"},
		{"host 2001:db8::1", "game6 dns6"},
		{"src net 1.0.0.0/8", "game rcon voice icmp arp"},
		{"dst net 9.9.9.8/31", "dns"},
		{"src net 2001:db8::/64", "game6"},
		{"net 2001:db8::/33", "game6 dns6"},
		{"ether src 00:01:02:03:04:05 and arp", "arp"},
		{"ether dst 00:01:02:03:04:05", ""},
	}
	for _, test := range tests {
		t.Run(test.expr, func(t *testing.T) {
			f, err := CompileFilter(test.expr)
			if err != nil {
				t.Fatalf("CompileFilter(%q) failed: %v", test.expr, err)
			}
			if got := strings.Join(matching(t, f, packets), " "); got != test.want {
				t.Errorf("%q recorded %q; want %q", test.expr, got, test.want)
			}
		})
	}
}

// matching returns the names of the packets f keeps.
func matching(t *testing.T, f *Filter, packets []filterPacket) []string {
	t.Helper()
	// The kernel gets the assembled form, so it has to exist too.
	if _, err := bpf.Assemble(f.Instructions()); err != nil {
		t.Fatalf("assemble: %v", err)
	}
	vm, err := bpf.NewVM(f.Instructions())
	if err != nil {
		t.Fatalf("NewVM: %v", err)
	}
	var names []string
	for _, p := range packets {
		n, err := vm.Run(p.frame)
		if err != nil {
			t.Fatalf("run on %s: %v", p.name, err)
		}
		if n > 0 {
			names = append(names, p.name)
		}
	}
	return names
}

// TestCompileFilterManyPorts covers programs whose jumps exceed the 255
// instructions a conditional jump can skip. The default filter has one term
// per advertised port, so a server with many ports produces them.
func TestCompileFilterManyPorts(t *testing.T) {
	packets := filterPackets()
	for _, count := range []int{12, 13, 40, 70} {
		terms := []string{"udp port 9999"}
		for i := range count {
			terms = append(terms, fmt.Sprintf("tcp port %d", 30000+i))
		}
		terms = append(terms, "udp port 53")
		expr := strings.Join(terms, " or ")

		f, err := CompileFilter(expr)
		if err != nil {
			t.Fatalf("%d ports: %v", count, err)
		}
		if got := matching(t, f, packets); !slices.Equal(got, []string{"dns", "dns6", "voice"}) {
			t.Errorf("%d ports recorded %q", count, got)
		}
		f, err = CompileFilter("udp and not (" + expr + ")")
		if err != nil {
			t.Fatalf("not %d ports: %v", count, err)
		}
		if got := matching(t, f, packets); len(got) != 0 {
			t.Errorf("excluding %d ports recorded %q", count, got)
		}
	}
}

func TestCompileFilterRejectsProgramOverKernelLimit(t *testing.T) {
	_, err := CompileFilter("port 1" + strings.Repeat(" or 1", 1000))
	if err == nil || !strings.Contains(err.Error(), "invalid filter: the filter is too long") {
		t.Fatalf("err = %v; want a length error", err)
	}
}

// TestCompileFilterRejectsWhatItCannotHonour lists expressions that are
// malformed or outside the supported subset. None may compile to a filter that
// ignores the part it does not understand.
func TestCompileFilterRejectsWhatItCannotHonour(t *testing.T) {
	for _, expr := range []string{
		" ", "()", "(tcp", "tcp)", "not", "tcp and", "or tcp", "tcp udp", "tcp and and udp",
		"tcp foo", "foo", "TCP", "1.2.3.4", "tcp or 80", "tcp & udp", "tcp | udp",
		"tcp[13] = 2", "udp[8:2] = 5", "len > 100", "ip proto 6", "gateway 10.0.0.1",
		"port", "port tcp", "port 65536", "port -1", "port http", "src port", "ip port 53",
		"host", "host example.com", "host 1.2.3", "host 1.2.3.4/24", "tcp host 1.2.3.4",
		"ip host 2001:db8::1", "ip6 host 1.2.3.4", "host fe80::1%eth0",
		"net 10", "net 10.0.0.1/8", "net 10.0.0.0/33", "ip6 net 10.0.0.0/8",
		"ether", "ether host 1.2.3.4", "ether port 80", "ether net 10.0.0.0/8",
	} {
		t.Run(expr, func(t *testing.T) {
			f, err := CompileFilter(expr)
			if err == nil || f != nil {
				t.Fatalf("CompileFilter(%q) = %v, %v; want a rejection", expr, f, err)
			}
			if !strings.Contains(err.Error(), "invalid filter") {
				t.Errorf("error = %q; want substring 'invalid filter'", err)
			}
		})
	}
}
