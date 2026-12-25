package capture

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// supportedForms ends the errors for words the parser does not know.
const supportedForms = "use tcp, udp, ip, ip6, arp, rarp, or [src|dst] host, net or port with a number or address"

// Directions of a host, net or port condition. The zero value, "src or dst",
// is the language's default.
const (
	dirEither = iota
	dirSrc
	dirDst
	dirBoth
)

// qualifiers is what precedes a value: "tcp dst port" in "tcp dst port 80".
type qualifiers struct {
	proto string // "", or a protocol keyword
	dir   int
	kind  string // "", "host", "net" or "port"
}

// parser reads the subset of pcap-filter(7) the sidecar supports. It refuses
// everything else: a word it skipped would make the capture record something
// other than what the filter says.
type parser struct {
	tokens []string
	// last holds the qualifiers a bare value inherits, so "port 53 or 80"
	// means "port 53 or port 80".
	last qualifiers
}

// parseFilter turns expr into a condition tree. As in pcap-filter(7), "not"
// binds tightest, and "and" and "or" have equal precedence and group from the
// left: "a or b and c" means "(a or b) and c".
func parseFilter(expr string) (condition, error) {
	p := &parser{tokens: tokenize(expr)}
	c, err := p.expression()
	if err != nil {
		return nil, err
	}
	if tok := p.peek(); tok != "" {
		return nil, fmt.Errorf("unexpected %q; %s", tok, supportedForms)
	}
	return c, nil
}

// tokenize splits expr into words, parentheses and operators, spelling the
// symbolic operators as words. A lone "&" or "|" stays part of its word, which
// the parser then refuses.
func tokenize(expr string) []string {
	return strings.Fields(strings.NewReplacer(
		"(", " ( ", ")", " ) ", "&&", " and ", "||", " or ", "!", " not ",
	).Replace(expr))
}

// peek returns the next token, or "" at the end.
func (p *parser) peek() string {
	if len(p.tokens) == 0 {
		return ""
	}
	return p.tokens[0]
}

// accept consumes the next token if it is one of words, and returns it.
func (p *parser) accept(words ...string) string {
	tok := p.peek()
	for _, w := range words {
		if tok == w {
			p.tokens = p.tokens[1:]
			return tok
		}
	}
	return ""
}

func (p *parser) expression() (condition, error) {
	left, err := p.term()
	if err != nil {
		return nil, err
	}
	for {
		op := p.accept("and", "or")
		if op == "" {
			return left, nil
		}
		right, err := p.term()
		if err != nil {
			return nil, err
		}
		if op == "and" {
			left = all{left, right}
		} else {
			left = anyOf{left, right}
		}
	}
}

func (p *parser) term() (condition, error) {
	if p.accept("not") != "" {
		c, err := p.term()
		if err != nil {
			return nil, err
		}
		return negated{c}, nil
	}
	if p.accept("(") != "" {
		c, err := p.expression()
		if err != nil {
			return nil, err
		}
		if p.accept(")") == "" {
			return nil, fmt.Errorf("missing closing parenthesis")
		}
		return c, nil
	}
	return p.primitive()
}

// primitive reads one condition: a protocol, or a value with its qualifiers.
func (p *parser) primitive() (condition, error) {
	q := qualifiers{proto: p.accept("ether", "ip", "ip6", "arp", "rarp", "tcp", "udp")}
	hasDir := p.direction(&q)
	q.kind = p.accept("host", "net", "port")

	if !hasDir && q.kind == "" {
		if q.proto != "" {
			return protocol(q.proto)
		}
		q = p.last
	} else if q.kind == "" {
		q.kind = "host"
	}

	value := p.peek()
	switch value {
	case "":
		return nil, fmt.Errorf("unexpected end of expression")
	case "(", ")", "and", "or", "not":
		return nil, fmt.Errorf("unexpected %q", value)
	}
	if q.kind == "" {
		return nil, fmt.Errorf("unsupported word %q; %s", value, supportedForms)
	}
	p.tokens = p.tokens[1:]
	p.last = q

	switch q.kind {
	case "port":
		return portCondition(q, value)
	case "net":
		return netCondition(q, value)
	default:
		return hostCondition(q, value)
	}
}

// direction reads "src", "dst", "src or dst" or "src and dst" into q and
// reports whether there was one.
func (p *parser) direction(q *qualifiers) bool {
	switch p.accept("src", "dst") {
	case "src":
		q.dir = dirSrc
		if len(p.tokens) > 1 && p.tokens[1] == "dst" {
			switch p.accept("and", "or") {
			case "and":
				q.dir = dirBoth
			case "or":
				q.dir = dirEither
			default:
				return true
			}
			p.accept("dst")
		}
		return true
	case "dst":
		q.dir = dirDst
		return true
	}
	return false
}

func protocol(name string) (condition, error) {
	switch name {
	case "tcp":
		return transport(ipProtoTCP), nil
	case "udp":
		return transport(ipProtoUDP), nil
	case "ether":
		return nil, fmt.Errorf(`"ether" needs a host address`)
	default:
		return etherType(etherTypes[name]), nil
	}
}

func portCondition(q qualifiers, value string) (condition, error) {
	var protos []uint32
	switch q.proto {
	case "tcp":
		protos = []uint32{ipProtoTCP}
	case "udp":
		protos = []uint32{ipProtoUDP}
	case "":
		protos = []uint32{ipProtoTCP, ipProtoUDP, ipProtoSCTP}
	default:
		return nil, fmt.Errorf("%q cannot qualify a port; use tcp or udp", q.proto)
	}
	port, err := strconv.ParseUint(value, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("invalid port %q; use a number from 0 to 65535", value)
	}
	return port4or6(protos, q.dir, uint32(port)), nil
}

func hostCondition(q qualifiers, value string) (condition, error) {
	if q.proto == "ether" {
		mac, err := net.ParseMAC(value)
		if err != nil || len(mac) != 6 {
			return nil, fmt.Errorf("invalid ethernet address %q", value)
		}
		return direct(q.dir, macAt(etherSrc, mac), macAt(etherDst, mac)), nil
	}
	// Names are refused rather than looked up: the filter is compiled more
	// than once per capture, and each lookup could give other addresses.
	addr, err := netip.ParseAddr(value)
	if err != nil || addr.Zone() != "" {
		return nil, fmt.Errorf("invalid host %q; use an IP address", value)
	}
	return addressCondition(q, netip.PrefixFrom(addr, addr.BitLen()))
}

func netCondition(q qualifiers, value string) (condition, error) {
	if !strings.Contains(value, "/") {
		return hostCondition(q, value)
	}
	prefix, err := netip.ParsePrefix(value)
	if err != nil {
		return nil, fmt.Errorf("invalid net %q; use a network such as 10.0.0.0/8", value)
	}
	if prefix != prefix.Masked() {
		return nil, fmt.Errorf("invalid net %q; it has bits set past the mask, use %s", value, prefix.Masked())
	}
	return addressCondition(q, prefix)
}

// addressCondition matches prefix in the headers q.proto allows. Without a
// protocol an IPv4 address also matches ARP and RARP, as in pcap-filter(7).
func addressCondition(q qualifiers, prefix netip.Prefix) (condition, error) {
	protos := []string{q.proto}
	if q.proto == "" {
		protos = []string{"ip6"}
		if prefix.Addr().Is4() {
			protos = []string{"ip", "arp", "rarp"}
		}
	}
	var c anyOf
	for _, proto := range protos {
		offsets, ok := addressOffsets[proto]
		if !ok {
			return nil, fmt.Errorf("%q cannot qualify a host or net; use ip, ip6, arp or rarp", proto)
		}
		if prefix.Addr().Is4() == (proto == "ip6") {
			return nil, fmt.Errorf("address %s does not fit %q", prefix.Addr(), proto)
		}
		c = append(c, all{
			etherType(etherTypes[proto]),
			direct(q.dir, prefixAt(offsets.src, prefix), prefixAt(offsets.dst, prefix)),
		})
	}
	return c, nil
}
