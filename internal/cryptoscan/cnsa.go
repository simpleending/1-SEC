package cryptoscan

import (
	"regexp"
	"slices"
	"strings"
)

// The Commercial National Security Algorithm Suite 2.0 of the NSA allows one
// algorithm for each use. Version 2.1 of its FAQ (December 2024) replaced the
// yearly table of 2022 by three dates for all national security systems.

// CNSASource says where these rules come from and whom they bind.
const CNSASource = "Rules: NSA, Commercial National Security Algorithm Suite 2.0, with the dates of its FAQ version 2.1 (December 2024). They bind US National Security Systems and their suppliers, unless NSA names an exception, and nobody else. New purchases must support them from 1 January 2027, equipment that cannot is taken out of use by the end of 2030, and their use is mandatory from the end of 2031. Check the current paper of the NSA before you rely on a date."

const (
	cnsaBuy    = "new purchases must support it from 1 January 2027; mandatory from the end of 2031"
	cnsaCipher = "Switch it off when all clients speak AES-256."
	cnsaEnds   = "equipment that cannot do it is taken out of use by the end of 2030; mandatory from the end of 2031"
)

var (
	aes256     = regexp.MustCompile(`(?i)aes[-_]?256`)
	realCipher = regexp.MustCompile(`(?i)aes|chacha|des|rc4|arcfour|camellia|aria|blowfish|cast|seed|sm4|null`)
)

// cnsaName says whether the suite allows an algorithm for its use, and if that
// can be told at all.
func cnsaName(name string) (allowed, known bool) {
	a := Read(name)
	switch a.Class {
	case PostQuantum:
		switch a.Family {
		case "ML-KEM":
			return a.Bits == 1024, a.Bits != 0
		case "ML-DSA":
			return a.Bits == 87, a.Bits != 0
		case "LMS/XMSS":
			return true, true // for firmware and software only
		}
		return false, true // SLH-DSA is a NIST standard and not part of the suite
	case Unknown:
		return false, false
	}
	return false, true
}

// otherCipher leaves out what step 1 has already, such as 3DES.
func otherCipher(name string) bool {
	return realCipher.MatchString(name) && !aes256.MatchString(name) && Read(name).Old == ""
}

// PlanCNSA orders what the reports found by the rules of CNSA 2.0.
func PlanCNSA(reports []Report) []Step {
	steps := []Step{
		{Number: 1, Title: "Repair what is weak today", Why: "This needs no quantum computer.", When: "now"},
		{Number: 2, Title: "Change the key exchange to ML-KEM-1024", Why: "Traffic that is recorded today can be opened later. The suite takes ML-KEM-1024 alone: hybrids such as X25519MLKEM768 are good protection, and do not fit its TLS 1.3 profile.", When: cnsaBuy},
		{Number: 3, Title: "Change certificates and keys to ML-DSA-87", Why: "RSA, elliptic curves and smaller sizes of ML-DSA are not in the suite. LMS and XMSS are, for signing firmware and software.", When: cnsaEnds},
		{Number: 4, Title: "Allow only AES-256 as a cipher", Why: "AES-128 and ChaCha20 are safe ciphers today, and not in the suite.", When: cnsaBuy},
		{Number: 5, Title: "Find out what stayed unknown", Why: "An unknown result is no pass.", When: "before you call the list complete"},
	}
	work := make(workList, len(steps))
	for _, r := range reports {
		work.findings(r, func(string, string) {})         // step 2 judges the key exchange itself
		places, seen := []string{}, map[string][]string{} // a report of files covers many settings
		for _, a := range r.Algorithms {
			allowed, known := cnsaName(a.Name)
			switch {
			case a.Use == "key exchange":
				if seen[a.Where] == nil {
					places = append(places, a.Where)
				}
				seen[a.Where] = append(seen[a.Where], a.Name)
			case a.Use == "cipher" && otherCipher(a.Name):
				work.add(3, "cipher "+a.Name, cnsaCipher, a.Where)
			case a.Use == "host key" && known && !allowed:
				work.add(2, "host key "+a.Name, "Replace it when your SSH program supports ML-DSA-87.", a.Where)
			}
		}
		for _, place := range places {
			fits := slices.ContainsFunc(seen[place], func(name string) bool { allowed, _ := cnsaName(name); return allowed })
			switch {
			case fits:
			case r.Kind == "tls":
				// The TLS library of this program cannot ask for ML-KEM-1024 alone.
				work.add(4, "key exchange of TLS servers: seen "+strings.Join(seen[place], ", "), "This scan cannot ask a TLS server for ML-KEM-1024 alone. Look at the settings of the server.", place)
			default:
				work.add(1, "no ML-KEM-1024", "Add it when your program supports it.", place)
			}
		}
		for _, p := range r.Protocols {
			if p.Type != "tls" {
				continue // SSH names its ciphers above
			}
			if p.Version == "1.2" { // step 1 has the older ones
				work.add(1, "TLS 1.2", "The suite needs TLS 1.3, because TLS 1.2 has no ML-KEM.", r.Target)
			}
			for _, c := range p.Ciphers {
				if otherCipher(c) {
					work.add(3, "cipher "+c, cnsaCipher, r.Target)
				}
			}
		}
		for _, c := range r.Certificates {
			if weakKey(c.KeyAlgorithm, c.KeyBits) != "" {
				continue // step 1 has it
			}
			if allowed, known := cnsaName(c.KeyAlgorithm); known && !allowed {
				work.add(2, "certificates with "+keyText(c), "Ask the issuer for ML-DSA-87. For your own issuer, plan a new root.", c.Where+" ("+c.Subject+")")
			}
		}
		for _, k := range r.Keys {
			if k.Kind != "private" || weakKey(k.Algorithm, k.Bits) != "" {
				continue
			}
			if allowed, known := cnsaName(k.Algorithm); known && !allowed {
				work.add(2, "private keys: "+k.text(), "Replace the key when the program that uses it supports ML-DSA-87.", k.Where)
			}
		}
	}
	return work.into(steps)
}
