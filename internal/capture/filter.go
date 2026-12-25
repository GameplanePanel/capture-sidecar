package capture

import (
	"fmt"

	"golang.org/x/net/bpf"
)

// Filter represents a compiled BPF filter for packet capture.
// It must be validated before capture starts to provide early rejection
// of invalid expressions (FR-003).
type Filter struct {
	instructions []bpf.Instruction // compiled BPF program, ready for bpf.Assemble
	expr         string            // original expression for logging/debugging
}

// CompileFilter validates and compiles a BPF filter expression.
// It returns an error immediately if the filter is invalid, ensuring
// invalid filters are rejected before any capture starts (FR-003).
// An empty expression returns an error (no implicit default here);
// callers must construct a default port-based filter if needed.
//
// The language is the subset of pcap-filter(7) described in specs.md. Anything
// outside it is refused, because a filter that silently captures something
// other than what it says is worse than no capture at all.
func CompileFilter(expr string) (*Filter, error) {
	if expr == "" {
		return nil, fmt.Errorf("filter expression is empty")
	}

	parsed, err := parseFilter(expr)
	if err != nil {
		return nil, fmt.Errorf("invalid filter: %w", err)
	}
	instructions, err := compile(parsed)
	if err != nil {
		return nil, fmt.Errorf("invalid filter: %w", err)
	}

	if !testsPacketContents(instructions) {
		return nil, fmt.Errorf("invalid filter: %q compiled to a program with no packet test, so it would not restrict the capture at all", expr)
	}
	if !canDrop(instructions) {
		return nil, fmt.Errorf("invalid filter: %q compiled to a program that keeps every packet, so it would not restrict the capture at all", expr)
	}

	return &Filter{
		instructions: instructions,
		expr:         expr,
	}, nil
}

// testsPacketContents reports whether prog actually inspects the packet before
// deciding its fate. A BPF program without a conditional branch has a single
// execution path and therefore one verdict for every packet — it either keeps
// everything or drops everything — which is never what a capture filter is
// asked for. This is a structural backstop behind the parser.
func testsPacketContents(prog []bpf.Instruction) bool {
	for _, ins := range prog {
		switch ins.(type) {
		case bpf.JumpIf, bpf.JumpIfX:
			return true
		}
	}
	return false
}

// canDrop reports whether some packet can reach a drop verdict: a RetConstant
// returning 0 that is reachable from instruction 0 along some execution path.
// A RetA is treated as able to drop, since its value depends on the packet.
// Like testsPacketContents, this is a structural backstop: a program can hold
// conditional branches and still keep every packet.
func canDrop(prog []bpf.Instruction) bool {
	if len(prog) == 0 {
		return false
	}
	visited := make([]bool, len(prog))
	stack := []int{0}
	for len(stack) > 0 {
		i := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if i < 0 || i >= len(prog) || visited[i] {
			continue
		}
		visited[i] = true

		var next []int
		switch ins := prog[i].(type) {
		case bpf.JumpIf:
			next = []int{i + 1 + int(ins.SkipTrue), i + 1 + int(ins.SkipFalse)}
		case bpf.JumpIfX:
			next = []int{i + 1 + int(ins.SkipTrue), i + 1 + int(ins.SkipFalse)}
		case bpf.Jump:
			next = []int{i + 1 + int(ins.Skip)}
		case bpf.RetConstant:
			if ins.Val == 0 {
				return true
			}
		case bpf.RetA:
			return true
		default:
			next = []int{i + 1}
		}
		stack = append(stack, next...)
	}
	return false
}

// Expression returns the original filter expression string.
func (f *Filter) Expression() string {
	return f.expr
}

// Instructions returns the compiled BPF program as gopacket/x-net's portable
// []bpf.Instruction representation. Callers that need the kernel-consumable
// []bpf.RawInstruction form (e.g. for afpacket.TPacket.SetBPF) must assemble
// it first via golang.org/x/net/bpf.Assemble.
func (f *Filter) Instructions() []bpf.Instruction {
	return f.instructions
}
