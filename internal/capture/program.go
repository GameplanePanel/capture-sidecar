package capture

import (
	"encoding/binary"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"

	"golang.org/x/net/bpf"
)

// maxProgramLength is the kernel's limit on a classic BPF program
// (BPF_MAXINSNS).
const maxProgramLength = 4096

// keepBytes is the verdict for a matching packet: keep up to this many bytes,
// which is more than any frame holds. Truncation to the snaplen comes later.
const keepBytes = 0x40000

const (
	ipProtoTCP  = 6
	ipProtoUDP  = 17
	ipProtoSCTP = 132
	// ip6Fragment is the IPv6 next-header value of a fragment header.
	ip6Fragment = 44
)

// Offsets into an Ethernet frame.
const (
	etherDst        = 0
	etherSrc        = 6
	etherTypeOffset = 12
	ipHeader        = 14
	ip4Fragment     = 20
	ip4Protocol     = 23
	ip6NextHeader   = 20
	ip6Payload      = 54
)

// ip4FragmentMask selects the fragment offset next to the IPv4 flags.
const ip4FragmentMask = 0x1fff

var etherTypes = map[string]uint32{
	"ip":   0x0800,
	"arp":  0x0806,
	"rarp": 0x8035,
	"ip6":  0x86dd,
}

// addressOffsets locates the source and destination address per protocol.
var addressOffsets = map[string]struct{ src, dst uint32 }{
	"ip":   {26, 30},
	"arp":  {28, 38},
	"rarp": {28, 38},
	"ip6":  {22, 38},
}

// condition is a yes/no question about a packet.
type condition interface {
	// emit adds the condition's code in front of p. Execution continues at
	// position yes when the packet matches and at no when it does not. It
	// returns the position the code starts at.
	emit(p *program, yes, no int) int
}

type (
	// all matches when every condition does; empty, it always matches.
	all []condition
	// anyOf matches when at least one condition does.
	anyOf []condition
	// negated matches when its condition does not.
	negated struct{ condition }
	// equals matches when the value loaded by load is val.
	equals struct {
		load []bpf.Instruction
		val  uint32
	}
)

func (c all) emit(p *program, yes, no int) int {
	for _, sub := range slices.Backward(c) {
		yes = sub.emit(p, yes, no)
	}
	return yes
}

func (c anyOf) emit(p *program, yes, no int) int {
	for _, sub := range slices.Backward(c) {
		no = sub.emit(p, yes, no)
	}
	return no
}

func (c negated) emit(p *program, yes, no int) int {
	return c.condition.emit(p, no, yes)
}

func (c equals) emit(p *program, yes, no int) int {
	yes, no = p.near(yes), p.near(no)
	p.prepend(bpf.JumpIf{Cond: bpf.JumpEqual, Val: c.val, SkipTrue: p.shortSkip(yes), SkipFalse: p.shortSkip(no)})
	for _, ins := range slices.Backward(c.load) {
		p.prepend(ins)
	}
	return len(p.reversed) - 1
}

// program is built from its last instruction to its first, because BPF only
// jumps forward: every jump target exists before the jump to it is added.
// A position is an index into reversed.
type program struct {
	reversed []bpf.Instruction
}

func (p *program) prepend(ins bpf.Instruction) {
	p.reversed = append(p.reversed, ins)
}

// distance is the number of instructions between the next one prepended and
// position to.
func (p *program) distance(to int) int {
	return len(p.reversed) - 1 - to
}

// near returns a position equivalent to to that a conditional jump can reach.
// Those skip at most 255 instructions, so a farther target gets an
// unconditional jump in between. One instruction is left spare for the second
// target's own intermediate jump.
func (p *program) near(to int) int {
	d := p.distance(to)
	if d < math.MaxUint8 || d > math.MaxUint32 {
		return to
	}
	p.prepend(bpf.Jump{Skip: uint32(d)})
	return len(p.reversed) - 1
}

// shortSkip is the skip count of a conditional jump to a position from near.
func (p *program) shortSkip(to int) uint8 {
	d := p.distance(to)
	if d < 0 || d > math.MaxUint8 {
		panic("capture: conditional jump target out of range")
	}
	return uint8(d)
}

// compile turns c into a program that keeps the packets it matches.
func compile(c condition) ([]bpf.Instruction, error) {
	p := &program{reversed: []bpf.Instruction{bpf.RetConstant{Val: 0}, bpf.RetConstant{Val: keepBytes}}}
	c.emit(p, 1, 0)
	if n := len(p.reversed); n > maxProgramLength {
		return nil, fmt.Errorf("the filter is too long: it needs %d instructions and the kernel accepts %d", n, maxProgramLength)
	}
	slices.Reverse(p.reversed)
	return p.reversed, nil
}

func field(offset uint32, size int, val uint32) condition {
	return equals{[]bpf.Instruction{bpf.LoadAbsolute{Off: offset, Size: size}}, val}
}

func maskedField(offset uint32, size int, mask, val uint32) condition {
	return equals{[]bpf.Instruction{
		bpf.LoadAbsolute{Off: offset, Size: size},
		bpf.ALUOpConstant{Op: bpf.ALUOpAnd, Val: mask},
	}, val}
}

// direct applies a direction to a source and a destination condition.
func direct(dir int, src, dst condition) condition {
	switch dir {
	case dirSrc:
		return src
	case dirDst:
		return dst
	case dirBoth:
		return all{src, dst}
	default:
		return anyOf{src, dst}
	}
}

func etherType(t uint32) condition {
	return field(etherTypeOffset, 2, t)
}

// transport matches a TCP or UDP packet, IPv6 fragments included.
func transport(proto uint32) condition {
	return anyOf{
		all{etherType(etherTypes["ip"]), field(ip4Protocol, 1, proto)},
		all{etherType(etherTypes["ip6"]), anyOf{
			field(ip6NextHeader, 1, proto),
			all{field(ip6NextHeader, 1, ip6Fragment), field(ip6Payload, 1, proto)},
		}},
	}
}

// port4or6 matches a port in the header of any of protos. Only the first
// fragment of an IPv4 packet carries ports, so later ones never match.
func port4or6(protos []uint32, dir int, port uint32) condition {
	var proto4, proto6 anyOf
	for _, proto := range protos {
		proto4 = append(proto4, field(ip4Protocol, 1, proto))
		proto6 = append(proto6, field(ip6NextHeader, 1, proto))
	}
	// The IPv4 header has a variable length, which LoadMemShift puts in X.
	port4 := func(offset uint32) condition {
		return equals{[]bpf.Instruction{
			bpf.LoadMemShift{Off: ipHeader},
			bpf.LoadIndirect{Off: ipHeader + offset, Size: 2},
		}, port}
	}
	return anyOf{
		all{
			etherType(etherTypes["ip"]), proto4,
			maskedField(ip4Fragment, 2, ip4FragmentMask, 0),
			direct(dir, port4(0), port4(2)),
		},
		all{
			etherType(etherTypes["ip6"]), proto6,
			direct(dir, field(ip6Payload, 2, port), field(ip6Payload+2, 2, port)),
		},
	}
}

func macAt(offset uint32, mac net.HardwareAddr) condition {
	return all{
		field(offset, 2, uint32(binary.BigEndian.Uint16(mac))),
		field(offset+2, 4, binary.BigEndian.Uint32(mac[2:])),
	}
}

// prefixAt matches the address at offset against prefix, one 32-bit word at a
// time and only as far as the mask reaches.
func prefixAt(offset uint32, prefix netip.Prefix) condition {
	var c all
	addr := prefix.Addr().AsSlice()
	for bits := prefix.Bits(); bits > 0; bits -= 32 {
		word := binary.BigEndian.Uint32(addr)
		if bits >= 32 {
			c = append(c, field(offset, 4, word))
		} else {
			c = append(c, maskedField(offset, 4, math.MaxUint32<<(32-bits), word))
		}
		addr = addr[4:]
		offset += 4
	}
	return c
}
