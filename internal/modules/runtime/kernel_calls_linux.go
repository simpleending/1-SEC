//go:build linux && (amd64 || arm64)

package runtime

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	goruntime "runtime"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

// One message from the kernel, built on the probe's stack.
const (
	callBase  = -callBytes // from the frame pointer
	callText  = callBase + callTextAt
	callSpare = callBase - 8
)

// registers holds where struct pt_regs keeps the first four arguments of a
// kernel function, and the second argument of a system call.
var registers = map[string][5]int16{
	"amd64": {112, 104, 96, 88, 104},
	"arm64": {0, 8, 16, 24, 8},
}[goruntime.GOARCH]

type kernelProbe struct {
	kind    uint32
	symbols []string // each is a separate place to listen
	body    asm.Instructions
	other   int    // above 0: used only when no way with a lower number works
	trace   string // group and name of a fixed place in the kernel, instead of a function
}

func loadArgument(to asm.Register, n int) asm.Instruction {
	return asm.LoadMem(to, asm.R6, registers[n], asm.DWord)
}

// readKernel copies size bytes from the address in R3 to the stack.
func readKernel(to int16, size int32, function asm.BuiltinFunc) asm.Instructions {
	return asm.Instructions{
		asm.Mov.Reg(asm.R1, asm.RFP), asm.Add.Imm(asm.R1, int32(to)), asm.Mov.Imm(asm.R2, size), function.Call(),
	}
}

func join(parts ...asm.Instructions) (all asm.Instructions) {
	for _, p := range parts {
		all = append(all, p...)
	}
	return all
}

// processKey puts the number of the calling program where a map key is read.
func processKey() asm.Instructions {
	return asm.Instructions{
		asm.LoadMem(asm.R1, asm.RFP, callBase+4, asm.Word), asm.StoreMem(asm.RFP, callSpare, asm.R1, asm.Word),
		asm.Mov.Reg(asm.R2, asm.RFP), asm.Add.Imm(asm.R2, callSpare),
	}
}

func rememberNetworkUser(users *ebpf.Map) asm.Instructions {
	return join(processKey(), asm.Instructions{
		asm.StoreImm(asm.RFP, callSpare+4, 1, asm.Word),
		asm.Mov.Reg(asm.R3, asm.RFP), asm.Add.Imm(asm.R3, callSpare+4), asm.Mov.Imm(asm.R4, 0),
		asm.LoadMapPtr(asm.R1, users.FD()), asm.FnMapUpdateElem.Call(),
	})
}

// onlyTwoDots leaves unless the text names a password file, or climbs with two
// dots and names a place that matters. It looks at eight letters at a time.
// Every opened file passes here, so it must cost next to nothing.
func onlyTwoDots() asm.Instructions {
	const low = 0x7f7f7f7f7f7f7f7f
	code := asm.Instructions{
		asm.LoadImm(asm.R8, 0x2e2e2e2e2e2e2e2e, asm.DWord), asm.LoadImm(asm.R5, low, asm.DWord), asm.Mov.Imm(asm.R7, 0),
		asm.LoadMem(asm.R1, asm.RFP, callText, asm.DWord),
	}
	for _, start := range passwordStarts { // who reads these can be gone before anybody looks
		code = append(code, asm.LoadImm(asm.R2, int64(binary.NativeEndian.Uint64([]byte(start))), asm.DWord), asm.JEq.Reg(asm.R1, asm.R2, "send")) // #nosec G115 -- only the bits matter
	}
	for at := int16(0); at < callTextBytes; at += 8 {
		code = append(code,
			asm.LoadMem(asm.R1, asm.RFP, callText+at, asm.DWord), asm.Xor.Reg(asm.R1, asm.R8),
			// R2 becomes 0x80 in each byte that is a dot.
			asm.Mov.Reg(asm.R2, asm.R1), asm.And.Reg(asm.R2, asm.R5), asm.Add.Reg(asm.R2, asm.R5),
			asm.Or.Reg(asm.R2, asm.R1), asm.Or.Reg(asm.R2, asm.R5), asm.Xor.Imm(asm.R2, -1),
			asm.Mov.Reg(asm.R3, asm.R2), asm.LSh.Imm(asm.R3, 8), asm.Or.Reg(asm.R3, asm.R7), asm.And.Reg(asm.R3, asm.R2),
			asm.JNE.Imm(asm.R3, 0, "climbs"),
			asm.Mov.Reg(asm.R7, asm.R2), asm.RSh.Imm(asm.R7, 56),
		)
	}
	code = append(code, asm.Ja.Label("exit"), asm.Mov.Imm(asm.R2, 0).WithSymbol("climbs"))
	// Compilers climb all day. Only the places that matter are worth a message.
	for at := int16(0); at < callTextBytes; at++ {
		code = append(code, asm.LoadMem(asm.R1, asm.RFP, callText+at, asm.Byte), asm.LSh.Imm32(asm.R2, 8), asm.Or.Reg32(asm.R2, asm.R1),
			asm.JEq.Imm(asm.R2, letters("etc/"), "send"), asm.JEq.Imm(asm.R2, letters(".ssh"), "send"), asm.JEq.Imm(asm.R2, letters("id_r"), "send"))
	}
	return append(code, asm.Ja.Label("exit"))
}

func letters(four string) int32 {
	return int32(four[0])<<24 | int32(four[1])<<16 | int32(four[2])<<8 | int32(four[3])
}

// openedPaths listens where the kernel opens a file. The name of that place
// changed between kernels; the calls that programs make did not.
func openedPaths() []kernelProbe {
	inside := join(
		asm.Instructions{loadArgument(asm.R3, 1)}, readKernel(callSpare, 8, asm.FnProbeReadKernel), // the name is the first field
		asm.Instructions{asm.LoadMem(asm.R3, asm.RFP, callSpare, asm.DWord)}, readKernel(callText, callTextBytes, asm.FnProbeReadKernelStr),
		onlyTwoDots())
	called := func(argument int16) asm.Instructions {
		return join(
			asm.Instructions{loadArgument(asm.R3, 0), asm.Add.Imm(asm.R3, int32(argument))}, readKernel(callSpare, 8, asm.FnProbeReadKernel),
			asm.Instructions{asm.LoadMem(asm.R3, asm.RFP, callSpare, asm.DWord)}, readKernel(callText, callTextBytes, asm.FnProbeReadUserStr),
			onlyTwoDots())
	}
	ways := []kernelProbe{
		{kind: callOpenUp, symbols: []string{"do_filp_open"}, body: inside, other: 1},
		{kind: callOpenUp, symbols: []string{"do_file_open"}, body: inside, other: 2},
		{kind: callOpenUp, symbols: []string{"sys_openat", "sys_openat2"}, body: called(registers[4]), other: 3},
	}
	if goruntime.GOARCH == "amd64" { // arm64 has only the other two
		ways = append(ways, kernelProbe{kind: callOpenUp, symbols: []string{"sys_open"}, body: called(registers[0]), other: 3})
	}
	return ways
}

func kernelProbes(users *ebpf.Map) []kernelProbe {
	probes := append(openedPaths(),
		kernelProbe{kind: callTraceMe, symbols: []string{"security_ptrace_traceme"}},
		kernelProbe{kind: callSymlink, symbols: []string{"security_inode_symlink"}, body: join(
			asm.Instructions{loadArgument(asm.R3, 2)}, readKernel(callText, callTextBytes, asm.FnProbeReadKernelStr),
			asm.Instructions{ // the names that matter are short and start at the root
				asm.JSGT.Imm(asm.R0, 32, "exit"),
				asm.LoadMem(asm.R1, asm.RFP, callText, asm.Byte), asm.JNE.Imm(asm.R1, '/', "exit"),
			})},
		kernelProbe{kind: callPacket, symbols: []string{"security_socket_create"}, body: asm.Instructions{
			loadArgument(asm.R1, 0), asm.JNE.Imm32(asm.R1, 17, "exit"), // AF_PACKET
			loadArgument(asm.R1, 3), asm.JNE.Imm32(asm.R1, 0, "exit"), // made by the kernel itself
		}},
		kernelProbe{kind: callConnect, symbols: []string{"security_socket_connect"}, body: join(
			asm.Instructions{loadArgument(asm.R3, 1)}, readKernel(callText, 28, asm.FnProbeReadKernel),
			asm.Instructions{
				asm.LoadMem(asm.R1, asm.RFP, callText, asm.Half),
				asm.JEq.Imm(asm.R1, 2, "network"), asm.JNE.Imm(asm.R1, 10, "exit"), // IPv4 and IPv6
				asm.LoadMem(asm.R1, asm.RFP, callBase+4, asm.Word).WithSymbol("network"),
			}, rememberNetworkUser(users),
			asm.Instructions{ // ports 443 and 6443 as they stand in memory
				asm.LoadMem(asm.R1, asm.RFP, callText+2, asm.Half), asm.JEq.Imm(asm.R1, 0xbb01, "send"), asm.JNE.Imm(asm.R1, 0x2b19, "exit"),
			})},
		kernelProbe{kind: callAccept, symbols: []string{"security_socket_accept"}, body: rememberNetworkUser(users)},
	)
	usesNetwork := join(processKey(), asm.Instructions{asm.LoadMapPtr(asm.R1, users.FD()), asm.FnMapLookupElem.Call(), asm.JEq.Imm(asm.R0, 0, "exit")})
	secondIsStream := join(
		asm.Instructions{loadArgument(asm.R3, 0), asm.Add.Imm(asm.R3, int32(registers[4]))}, readKernel(callSpare, 8, asm.FnProbeReadKernel),
		asm.Instructions{asm.LoadMem(asm.R1, asm.RFP, callSpare, asm.Word), asm.JGT.Imm(asm.R1, 2, "exit")}, usesNetwork)
	probes = append(probes, kernelProbe{kind: callStreams, symbols: []string{"sys_dup"}, body: usesNetwork}, kernelProbe{kind: callStreams, symbols: []string{"sys_dup3"}, body: secondIsStream})
	if goruntime.GOARCH == "amd64" { // arm64 has no dup2
		probes = append(probes, kernelProbe{kind: callStreams, symbols: []string{"sys_dup2"}, body: secondIsStream})
	}
	if body := linkedFile(); body != nil {
		probes = append(probes, kernelProbe{kind: callLink, symbols: []string{"security_inode_link"}, body: body})
	}
	return append(probes, changeProbes()...)
}

// linkedFile reads the number of the file that gets a second name. The layout
// of these structures differs per kernel, so the kernel's own description is needed.
func linkedFile() asm.Instructions {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return nil
	}
	offset := func(name, field string) int32 { return fieldOffset(spec, name, field) }
	inode, number, disk, device := offset("dentry", "d_inode"), offset("inode", "i_ino"), offset("inode", "i_sb"), offset("super_block", "s_dev")
	if min(inode, number, disk, device) < 0 {
		return nil
	}
	pointer := asm.LoadMem(asm.R3, asm.RFP, callSpare, asm.DWord)
	return join(
		asm.Instructions{loadArgument(asm.R3, 0), asm.Add.Imm(asm.R3, inode)}, readKernel(callSpare, 8, asm.FnProbeReadKernel),
		asm.Instructions{asm.LoadMem(asm.R7, asm.RFP, callSpare, asm.DWord), asm.Mov.Reg(asm.R3, asm.R7), asm.Add.Imm(asm.R3, number)}, readKernel(callBase+8, 8, asm.FnProbeReadKernel),
		asm.Instructions{asm.Mov.Reg(asm.R3, asm.R7), asm.Add.Imm(asm.R3, disk)}, readKernel(callSpare, 8, asm.FnProbeReadKernel),
		asm.Instructions{pointer, asm.Add.Imm(asm.R3, device)}, readKernel(callBase+16, 4, asm.FnProbeReadKernel))
}

// fieldOffset returns where a field lies in a structure of this kernel, or -1.
func fieldOffset(spec *btf.Spec, name, field string) int32 {
	var s *btf.Struct
	if spec.TypeByName(name, &s) != nil {
		return -1
	}
	var find func(members []btf.Member, start uint32) int32
	find = func(members []btf.Member, start uint32) int32 {
		for _, m := range members {
			at := start + m.Offset.Bytes()
			if m.Name == field {
				return int32(at) // #nosec G115 -- far below the limit
			}
			if m.Name != "" {
				continue
			}
			found := int32(-1) // newer kernels group fields in parts without a name
			switch part := btf.UnderlyingType(m.Type).(type) {
			case *btf.Struct:
				found = find(part.Members, at)
			case *btf.Union:
				found = find(part.Members, at)
			}
			if found >= 0 {
				return found
			}
		}
		return -1
	}
	return find(s.Members, 0)
}

// firstProcessNames is the number of the space in which the kernel itself counts programs.
const firstProcessNames = 0xeffffffc

// callingProcess stores the number of the calling program. WSL and containers
// count their programs separately, and 1-SEC has to use the count it lives in.
func callingProcess() asm.Instructions {
	var st unix.Stat_t
	if unix.Stat("/proc/self/ns/pid", &st) != nil || st.Ino == firstProcessNames {
		return asm.Instructions{asm.FnGetCurrentPidTgid.Call(), asm.RSh.Imm(asm.R0, 32), asm.StoreMem(asm.RFP, callBase+4, asm.R0, asm.Word)}
	}
	return asm.Instructions{
		asm.LoadImm(asm.R1, int64(kernelDisk(st.Dev)), asm.DWord), asm.LoadImm(asm.R2, int64(st.Ino), asm.DWord), // #nosec G115 -- both are small
		asm.Mov.Reg(asm.R3, asm.RFP), asm.Add.Imm(asm.R3, callSpare), asm.Mov.Imm(asm.R4, 8), asm.FnGetNsCurrentPidTgid.Call(),
		asm.JNE.Imm(asm.R0, 0, "exit"), // a program of somebody else
		asm.LoadMem(asm.R1, asm.RFP, callSpare+4, asm.Word), asm.StoreMem(asm.RFP, callBase+4, asm.R1, asm.Word),
	}
}

func (p kernelProbe) program(events *ebpf.Map) *ebpf.ProgramSpec {
	code := asm.Instructions{asm.Mov.Reg(asm.R6, asm.R1), asm.Mov.Imm(asm.R1, 0)}
	for at := int16(callBase); at < 0; at += 8 {
		code = append(code, asm.StoreMem(asm.RFP, at, asm.R1, asm.DWord))
	}
	code = append(code, asm.StoreMem(asm.RFP, callSpare, asm.R1, asm.DWord), asm.StoreImm(asm.RFP, callBase, int64(p.kind), asm.Word))
	code = append(code, callingProcess()...)
	code = append(code, asm.Mov.Reg(asm.R1, asm.RFP), asm.Add.Imm(asm.R1, callBase+callNameAt), asm.Mov.Imm(asm.R2, callNameBytes), asm.FnGetCurrentComm.Call())
	code = append(code, p.body...)
	if p.kind != callAccept { // that one only helps another check
		code = append(code,
			asm.Mov.Reg(asm.R1, asm.R6).WithSymbol("send"), asm.LoadMapPtr(asm.R2, events.FD()), asm.LoadImm(asm.R3, 0xffffffff, asm.DWord),
			asm.Mov.Reg(asm.R4, asm.RFP), asm.Add.Imm(asm.R4, callBase), asm.Mov.Imm(asm.R5, callBytes), asm.FnPerfEventOutput.Call())
	}
	code = append(code, asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"), asm.Return())
	// The kernel offers these functions only to code that is also under the GPL.
	kind := ebpf.Kprobe
	if p.trace != "" {
		kind = ebpf.TracePoint
	}
	return &ebpf.ProgramSpec{Name: "onesec_watch", Type: kind, License: "Dual MIT/GPL", Instructions: code}
}

// watchKernelCalls asks the kernel to report a few calls. The probes only
// observe, the kernel checks each before it accepts it, and all of them are
// gone when this program ends, however it ends.
func watchKernelCalls(ctx context.Context, listen callListener) {
	status := listen.status
	_ = rlimit.RemoveMemlock() // only old kernels need it
	events, err := ebpf.NewMap(&ebpf.MapSpec{Name: "onesec_calls", Type: ebpf.PerfEventArray})
	if err != nil {
		status("unavailable", "no_permission_or_support", 0)
		return
	}
	defer events.Close()
	users, err := ebpf.NewMap(&ebpf.MapSpec{Name: "onesec_net", Type: ebpf.LRUHash, KeySize: 4, ValueSize: 4, MaxEntries: 16384})
	if err != nil {
		status("unavailable", "no_permission_or_support", 0)
		return
	}
	defer users.Close()
	reader, err := perf.NewReader(events, 64<<10)
	if err != nil {
		status("unavailable", "no_permission_or_support", 0)
		return
	}
	defer reader.Close()
	missing, kinds := false, map[uint32]int{}
	for _, p := range kernelProbes(users) {
		if used, works := kinds[p.kind]; works && used < p.other {
			continue
		}
		program, err := ebpf.NewProgram(p.program(events))
		if err != nil {
			missing = missing || p.other == 0
			listen.failed(p.symbols[0], err)
			continue
		}
		defer program.Close()
		for _, symbol := range p.symbols {
			var l link.Link
			if p.trace != "" {
				l, err = link.Tracepoint(p.trace, symbol, program, nil)
			} else {
				l, err = link.Kprobe(symbol, program, nil)
			}
			if err != nil {
				missing = missing || p.other == 0
				listen.failed(symbol, err)
				continue
			}
			defer l.Close()
			kinds[p.kind] = p.other
		}
	}
	delete(kinds, callAccept) // helps another check
	switch {
	case len(kinds) == 0:
		status("unavailable", "no_permission_or_support", 0)
		return
	case missing || len(kinds) < callChecks:
		status("degraded", "some_checks_unavailable", len(kinds))
	default:
		status("observed", "", len(kinds))
	}
	stop := context.AfterFunc(ctx, func() { reader.Close() })
	defer stop()
	defer listenFirst()()
	for {
		record, err := reader.Read()
		if errors.Is(err, perf.ErrClosed) || ctx.Err() != nil {
			return
		}
		if err != nil {
			status("degraded", "stream_unreadable", len(kinds))
			return
		}
		if record.LostSamples > 0 {
			listen.lost(record.LostSamples)
			continue
		}
		if c, ok := parseKernelCall(record.RawSample); ok {
			listen.take(c)
		}
	}
}

func parseKernelCall(b []byte) (c kernelCall, ok bool) {
	if len(b) < callBytes {
		return c, false
	}
	bo := binary.NativeEndian
	c = kernelCall{kind: bo.Uint32(b), pid: bo.Uint32(b[4:]), file: bo.Uint64(b[8:]), disk: bo.Uint32(b[16:])}
	name, _, _ := bytes.Cut(b[callNameAt:callTextAt], []byte{0})
	c.name = string(name)
	text := b[callTextAt:callBytes]
	if c.kind == callConnect {
		c.address = kernelAddress(text)
		return c, c.address.IsValid()
	}
	if c.kind == callRoot {
		c.exe.mode, c.exe.owner = c.disk, bo.Uint32(text)
		return c, true
	}
	text, _, _ = bytes.Cut(text, []byte{0})
	c.text = string(text)
	return c, true
}
