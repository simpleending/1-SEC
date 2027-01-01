package hostcheck

import (
	"strings"

	"github.com/1sec-project/1sec/internal/cryptoscan"
)

var sshPrograms = []string{"/usr/bin/ssh", "/bin/ssh"}

// sshNames returns one list of algorithms of the SSH server, and false when it
// is not known. Without sshd -T only a complete list in a file says enough: the
// defaults change from version to version, and +, - and ^ change those.
func (h *host) sshNames(key string) ([]string, bool) {
	s := h.sshSettings()
	value := s.values[key]
	if value == "" || strings.HasPrefix(s.source, "configuration") && strings.ContainsAny(value[:1], "+-^") {
		return nil, false
	}
	return strings.Split(value, ","), true
}

func sshOldAlgorithms(h *host) outcome {
	s := h.sshSettings()
	if s.broken != nil {
		return *s.broken
	}
	var offer cryptoscan.SSHOffer
	var missing []string
	for _, list := range []struct {
		key string
		to  *[]string
	}{{"kexalgorithms", &offer.Exchange}, {"hostkeyalgorithms", &offer.HostKeys}, {"ciphers", &offer.Ciphers}, {"macs", &offer.MACs}} {
		names, known := h.sshNames(list.key)
		if !known {
			missing = append(missing, list.key)
		}
		*list.to = names
	}
	if old, _ := cryptoscan.OldSSH(offer); len(old) > 0 {
		return fail("offered: %s (%s)", list(old), s.source)
	}
	if len(missing) > 0 {
		return unknown("the list in use is not known for %s (%s)", strings.Join(missing, ", "), s.source)
	}
	return pass("none is offered (%s)", s.source)
}

func sshQuantumSafe(h *host) outcome {
	s := h.sshSettings()
	if s.broken != nil {
		return *s.broken
	}
	names, known := h.sshNames("kexalgorithms")
	if !known {
		return unknown("the list of key exchange methods in use is not known (%s)", s.source)
	}
	if safe, standard := cryptoscan.QuantumSafeSSH(names); standard {
		return pass("offered: %s (%s)", list(safe), s.source)
	} else if len(safe) > 0 {
		return pass("offered: %s, safe according to its makers, no NIST standard (%s)", list(safe), s.source)
	}
	// An old OpenSSH has none to turn on. That is an update, not a wrong setting.
	out, exit, err := h.run(sshPrograms, "-Q", "kex")
	if err != nil || exit != 0 {
		return unknown("none is offered, and it is not known if this OpenSSH has one")
	}
	if has, _ := cryptoscan.QuantumSafeSSH(strings.Fields(out)); len(has) > 0 {
		return fail("none is offered, but this OpenSSH has %s", list(has))
	}
	return unknown("this version of OpenSSH has none; 9.9 and later have mlkem768x25519-sha256")
}

var (
	sshOldCheck = check{"ssh-old-algorithms", "SSH offers no old algorithms",
		"Remove the named algorithms from KexAlgorithms, HostKeyAlgorithms, Ciphers and MACs in the SSH server configuration. Check old clients first.", sshOldAlgorithms}
	sshQuantumCheck = check{"ssh-quantum-safe", "SSH offers a key exchange that resists a quantum computer",
		"Add mlkem768x25519-sha256 or sntrup761x25519-sha512@openssh.com at the front of KexAlgorithms in the SSH server configuration, whichever this OpenSSH has.", sshQuantumSafe}
)
