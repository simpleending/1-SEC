//go:build linux && (amd64 || arm64)

package runtime

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

// changeProbes are the places where the kernel itself, the rights of a program
// or the memory of another one is changed.
func changeProbes() []kernelProbe {
	probes := []kernelProbe{
		// The fields of this place are fixed: marks at 8, where the name is at 12.
		{kind: callModule, symbols: []string{"module_load"}, trace: "module", body: join(
			asm.Instructions{
				asm.LoadMem(asm.R1, asm.R6, 8, asm.Word), asm.StoreMem(asm.RFP, callBase+16, asm.R1, asm.Word),
				asm.LoadMem(asm.R1, asm.R6, 12, asm.Word), asm.And.Imm(asm.R1, 0xffff), asm.Mov.Reg(asm.R3, asm.R6), asm.Add.Reg(asm.R3, asm.R1),
			}, readKernel(callText, 64, asm.FnProbeReadKernelStr))},
		// union bpf_attr: the kind at 0, the name at 48.
		{kind: callBPF, symbols: []string{"security_bpf"}, body: join(
			asm.Instructions{
				loadArgument(asm.R1, 0), asm.JNE.Imm32(asm.R1, 5, "exit"), // BPF_PROG_LOAD
				loadArgument(asm.R7, 1), asm.Mov.Reg(asm.R3, asm.R7),
			}, readKernel(callBase+16, 4, asm.FnProbeReadKernel),
			asm.Instructions{asm.Mov.Reg(asm.R3, asm.R7), asm.Add.Imm(asm.R3, 48)}, readKernel(callText, 16, asm.FnProbeReadKernel))},
		{kind: callMemory, symbols: []string{"sys_process_vm_writev"}, body: join(
			asm.Instructions{loadArgument(asm.R3, 0), asm.Add.Imm(asm.R3, int32(registers[0]))}, readKernel(callBase+8, 8, asm.FnProbeReadKernel))},
	}
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return probes
	}
	if body := becomesRoot(spec); body != nil {
		probes = append(probes, kernelProbe{kind: callRoot, symbols: []string{"commit_creds"}, body: body})
	}
	if body := writesMemory(spec); body != nil {
		probes = append(probes, kernelProbe{kind: callMemory, symbols: []string{"mem_write"}, body: body})
	}
	return probes
}

// follow replaces the address in a register with the one stored behind it.
func follow(register asm.Register, offset int32) asm.Instructions {
	return join(
		asm.Instructions{asm.Mov.Reg(asm.R3, register), asm.Add.Imm(asm.R3, offset)}, readKernel(callSpare, 8, asm.FnProbeReadKernel),
		asm.Instructions{asm.LoadMem(register, asm.RFP, callSpare, asm.DWord)})
}

// number reads four bytes behind an address into R1.
func number(from asm.Register, offset int32) asm.Instructions {
	return join(
		asm.Instructions{asm.Mov.Reg(asm.R3, from), asm.Add.Imm(asm.R3, offset)}, readKernel(callSpare, 4, asm.FnProbeReadKernel),
		asm.Instructions{asm.LoadMem(asm.R1, asm.RFP, callSpare, asm.Word)})
}

// becomesRoot reports a program without any root right that gets one, together
// with the rights and the owner of its file, read at this very moment.
func becomesRoot(spec *btf.Spec) asm.Instructions {
	at := func(name, field string) int32 { return fieldOffset(spec, name, field) }
	cred, mm := at("task_struct", "cred"), at("task_struct", "mm")
	uid, euid, suid, able := at("cred", "uid"), at("cred", "euid"), at("cred", "suid"), at("cred", "cap_effective")
	exe, inode, mode, owner := at("mm_struct", "exe_file"), at("file", "f_inode"), at("inode", "i_mode"), at("inode", "i_uid")
	if min(cred, mm, uid, euid, suid, able, exe, inode, mode, owner) < 0 {
		return nil
	}
	const changeAccount = 1 << 7 // CAP_SETUID
	return join(
		asm.Instructions{loadArgument(asm.R8, 0)}, number(asm.R8, euid), asm.Instructions{asm.JNE.Imm(asm.R1, 0, "exit"),
			asm.FnGetCurrentTask.Call(), asm.Mov.Reg(asm.R9, asm.R0), asm.Mov.Reg(asm.R7, asm.R0)}, follow(asm.R7, cred),
		number(asm.R7, euid), asm.Instructions{asm.JEq.Imm(asm.R1, 0, "exit")},
		number(asm.R7, suid), asm.Instructions{asm.JEq.Imm(asm.R1, 0, "exit")},
		number(asm.R7, able), asm.Instructions{asm.JSet.Imm(asm.R1, changeAccount, "exit")},
		number(asm.R7, uid), asm.Instructions{asm.JEq.Imm(asm.R1, 0, "exit"), asm.StoreMem(asm.RFP, callBase+8, asm.R1, asm.DWord)},
		follow(asm.R9, mm), asm.Instructions{asm.JEq.Imm(asm.R9, 0, "send")},
		follow(asm.R9, exe), asm.Instructions{asm.JEq.Imm(asm.R9, 0, "send")},
		follow(asm.R9, inode), asm.Instructions{asm.JEq.Imm(asm.R9, 0, "send"), asm.Mov.Reg(asm.R3, asm.R9), asm.Add.Imm(asm.R3, mode)},
		readKernel(callBase+16, 2, asm.FnProbeReadKernel),
		asm.Instructions{asm.Mov.Reg(asm.R3, asm.R9), asm.Add.Imm(asm.R3, owner)}, readKernel(callText, 4, asm.FnProbeReadKernel))
}

// writesMemory reports a write to /proc/NUMBER/mem of another program.
func writesMemory(spec *btf.Spec) asm.Instructions {
	at := func(name, field string) int32 { return fieldOffset(spec, name, field) }
	private, mm, owner, group := at("file", "private_data"), at("task_struct", "mm"), at("mm_struct", "owner"), at("task_struct", "tgid")
	if min(private, mm) < 0 {
		return nil
	}
	code := join(
		asm.Instructions{loadArgument(asm.R7, 0)}, follow(asm.R7, private),
		asm.Instructions{asm.FnGetCurrentTask.Call(), asm.Mov.Reg(asm.R8, asm.R0)}, follow(asm.R8, mm),
		asm.Instructions{asm.JEq.Reg(asm.R7, asm.R8, "exit")})
	var st unix.Stat_t
	if min(owner, group) < 0 || unix.Stat("/proc/self/ns/pid", &st) != nil || st.Ino != firstProcessNames {
		return code // whose memory it is stays unknown
	}
	return join(code, follow(asm.R7, owner), asm.Instructions{asm.JEq.Imm(asm.R7, 0, "send")},
		number(asm.R7, group), asm.Instructions{asm.StoreMem(asm.RFP, callBase+8, asm.R1, asm.DWord)})
}

const (
	hiddenFirst = time.Minute
	hiddenEvery = 10 * time.Minute
)

// watchHidden looks for programs that the list leaves out until ctx ends.
func (w *Watcher) watchHidden(ctx context.Context, s *processSensor, set func(func(*HiddenProgramStatus))) {
	mounts, err := readBounded("/proc/self/mountinfo", 4<<20)
	if err != nil || unix.Geteuid() != 0 && hidesOthers(string(mounts)) {
		set(func(h *HiddenProgramStatus) { h.State, h.Reason = "unavailable", "programs_of_others_not_visible" })
		return
	}
	wait := func(d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d):
			return true
		}
	}
	search := &hiddenSearch{proc: "/proc", pause: func() bool { return wait(5 * time.Millisecond) },
		exists: func(pid int) bool { _, err := unix.Getpgid(pid); return err == nil }}
	for pause := hiddenFirst; wait(pause); pause = hiddenEvery {
		text, _ := readBounded("/proc/sys/kernel/pid_max", 32)
		highest, err := strconv.Atoi(strings.TrimSpace(string(text)))
		if err != nil || highest < 1 || highest > 1<<22 {
			highest = 1 << 22
		}
		hidden, covered, err := search.pass(highest)
		if ctx.Err() != nil {
			return
		}
		set(func(h *HiddenProgramStatus) {
			if err != nil {
				h.State, h.Reason = "unavailable", "process_list_unreadable"
				return
			}
			h.State, h.Reason = "observed", ""
			h.Passes++
			h.Found += uint64(len(hidden) + len(covered)) // #nosec G115 -- a count is never negative
		})
		w.reportHidden("/proc", s.host, hidden, false)
		w.reportHidden("/proc", s.host, covered, true)
	}
}
