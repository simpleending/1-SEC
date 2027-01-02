package main

// "1sec usb block" keeps new USB storage from being used on Linux. A person
// starts it and ends it; no alert and no policy can. It writes one rule for
// udev, the part of Linux that sets up new devices, so nothing has to run.

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/1sec-project/1sec/internal/core"
)

const (
	usbRuleFile = "/etc/udev/rules.d/10-1sec-usb-storage.rules"
	usbRuleMark = "# Made by \"1sec usb block\". \"1sec usb allow\" removes it.\n"
)

// Characters that mean something else in a udev rule would change the rule.
var plainSerial = regexp.MustCompile(`^[A-Za-z0-9._:+-][A-Za-z0-9 ._:+-]{0,125}$`)

// usbStorage is one connected device that offers storage.
type usbStorage struct {
	vendor, product, serial, name string
	parts                         []string // its interfaces for storage
	blocked                       bool
}

func (d usbStorage) exact() bool { return plainSerial.MatchString(d.serial) }

func (d usbStorage) String() string {
	name := fmt.Sprintf("%s (%s:%s", d.name, d.vendor, d.product)
	if d.serial != "" {
		name += ", serial number " + core.PlainText(d.serial, 60)
	}
	return name + ")"
}

type usbBlocker struct {
	root   string // "" outside of tests
	reload func() error
}

func (b usbBlocker) at(path string) string { return filepath.Join(b.root, filepath.FromSlash(path)) }

func (b usbBlocker) text(path string) string {
	f, err := os.Open(b.at(path))
	if err != nil {
		return ""
	}
	defer f.Close()
	data, _ := io.ReadAll(io.LimitReader(f, 512))
	return strings.TrimRight(string(data), " \n") // udev does the same; a space in front counts
}

// connected lists the storage that hangs on USB now, also when it is blocked.
func (b usbBlocker) connected() ([]usbStorage, error) {
	const folder = "/sys/bus/usb/devices"
	entries, err := os.ReadDir(b.at(folder))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil // no USB at all
	} else if err != nil {
		return nil, err
	}
	found := map[string]*usbStorage{}
	var order []string
	for _, e := range entries {
		device, _, part := strings.Cut(e.Name(), ":")
		here := folder + "/" + e.Name()
		if !part || b.text(here+"/bInterfaceClass") != "08" {
			continue
		}
		d := found[device]
		if d == nil {
			top := folder + "/" + device + "/"
			d = &usbStorage{vendor: b.text(top + "idVendor"), product: b.text(top + "idProduct"), serial: b.text(top + "serial")}
			d.name = core.PlainText(strings.TrimSpace(b.text(top+"manufacturer")+" "+b.text(top+"product")), 80)
			if d.name == "" {
				d.name = "a device without a name"
			}
			found[device] = d
			order = append(order, device)
		}
		d.parts = append(d.parts, here)
		d.blocked = d.blocked || b.text(here+"/authorized") == "0"
	}
	slices.Sort(order)
	var out []usbStorage
	for _, device := range order {
		if usbNumber.MatchString(found[device].vendor) && usbNumber.MatchString(found[device].product) {
			out = append(out, *found[device])
		}
	}
	return out, nil
}

var usbNumber = regexp.MustCompile(`^[0-9a-f]{4}$`)

// usbRule blocks the storage part of a device only. So a keyboard with a built
// in reader goes on working as a keyboard.
func usbRule(stay []usbStorage) []byte {
	var out bytes.Buffer
	out.WriteString(usbRuleMark)
	out.WriteString(`ACTION!="add", GOTO="onesec_usb_end"
SUBSYSTEM!="usb", GOTO="onesec_usb_end"
ENV{DEVTYPE}!="usb_interface", GOTO="onesec_usb_end"
ATTR{bInterfaceClass}!="08", GOTO="onesec_usb_end"
`)
	for _, d := range stay {
		fmt.Fprintf(&out, `ATTRS{idVendor}=="%s", ATTRS{idProduct}=="%s"`, d.vendor, d.product)
		if d.exact() {
			fmt.Fprintf(&out, `, ATTRS{serial}=="%s"`, d.serial)
		}
		out.WriteString(", GOTO=\"onesec_usb_end\"\n")
	}
	out.WriteString("ATTR{authorized}=\"0\"\nLABEL=\"onesec_usb_end\"\n")
	return out.Bytes()
}

// active is false when there is no rule. Another file with this name is an error.
func (b usbBlocker) active() (bool, error) {
	data, err := os.ReadFile(b.at(usbRuleFile))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return false, nil
	case err != nil:
		return false, err
	case !bytes.HasPrefix(data, []byte(usbRuleMark)):
		return false, fmt.Errorf("%s was not made by 1-SEC, so it stays as it is", usbRuleFile)
	}
	return true, nil
}

func (b usbBlocker) block(stay []usbStorage) error {
	if _, err := b.active(); err != nil {
		return err
	}
	if _, err := os.Stat(b.at("/run/udev/control")); err != nil {
		return errors.New("udev does not run on this system, so the rule would do nothing")
	}
	path := b.at(usbRuleFile)
	before, missing := os.ReadFile(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { // #nosec G301 -- a folder of the system that everybody may read
		return err
	}
	if err := put(path, bytes.NewReader(usbRule(stay)), 0o644); err != nil {
		return err
	}
	if err := b.reload(); err != nil {
		if missing != nil {
			_ = os.Remove(path)
		} else {
			_ = put(path, bytes.NewReader(before), 0o644)
		}
		return fmt.Errorf("udev did not take the rule, so nothing was changed: %w", err)
	}
	return nil
}

// allow removes the rule and switches on what it had blocked.
func (b usbBlocker) allow() (was bool, err error) {
	if was, err = b.active(); err != nil || !was {
		return was, err
	}
	if err := os.Remove(b.at(usbRuleFile)); err != nil {
		return true, err
	}
	if err := b.reload(); err != nil {
		return true, fmt.Errorf("the rule is gone, but udev did not answer. Restart the computer to be sure: %w", err)
	}
	devices, err := b.connected()
	for _, d := range devices {
		for _, part := range d.parts {
			if d.blocked && b.text(part+"/authorized") == "0" {
				err = errors.Join(err, os.WriteFile(b.at(part+"/authorized"), []byte("1"), 0o200),
					os.WriteFile(b.at("/sys/bus/usb/drivers_probe"), []byte(filepath.Base(part)), 0o200))
			}
		}
	}
	if err != nil {
		return true, fmt.Errorf("the block is gone. Unplug the devices and plug them in again: %w", err)
	}
	return true, nil
}

func (b usbBlocker) status(out io.Writer) error {
	on, err := b.active()
	if err != nil {
		return err
	}
	devices, err := b.connected()
	if err != nil {
		return err
	}
	if on {
		fmt.Fprintln(out, "New USB storage is blocked on this computer. To end it: sudo 1sec usb allow")
	} else {
		fmt.Fprintln(out, "1-SEC blocks no USB storage on this computer.")
	}
	for _, d := range devices {
		state := "works"
		if d.blocked {
			state = "blocked"
		}
		fmt.Fprintf(out, "  %-8s %s\n", state, d)
	}
	if len(devices) == 0 {
		fmt.Fprintln(out, "No USB storage is connected.")
	}
	return nil
}

func showUSBPlan(out io.Writer, stay []usbStorage) {
	fmt.Fprint(out, `This blocks USB sticks, USB disks and card readers that are connected from now on,
also after a restart. Keyboards, printers and network adapters keep working.
Phones and cameras that show their files in another way are not blocked.

`)
	if len(stay) == 0 {
		fmt.Fprintln(out, "No USB storage is connected now, so there is no exception.")
	} else {
		fmt.Fprintln(out, "These are connected now and keep working, also when you plug them in again.\nUnplug what should not stay allowed, and run the command again:")
	}
	for _, d := range stay {
		note := ""
		if !d.exact() {
			note = ". It has no usable serial number, so every device of this model stays allowed"
		}
		fmt.Fprintf(out, "  %s%s\n", d, note)
	}
	fmt.Fprintf(out, "\nThe rule is %s. A device can lie about its name and number, and\nsomebody with root rights can remove the rule.\n", usbRuleFile)
}

func cmdUSB(args []string) {
	word := "status"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		word, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("usb", flag.ExitOnError)
	configPath := fs.String("config", "configs/default.yaml", "Config file path")
	yes := fs.Bool("yes", false, "Do it. Without this, only the plan is shown")
	parseFlags(fs, args)
	if fs.NArg() > 0 || !slices.Contains([]string{"status", "block", "allow"}, word) {
		errorf("use 1sec usb status, 1sec usb block or 1sec usb allow")
	}
	switch runtime.GOOS {
	case "linux":
	case "windows":
		errorf(`"1sec usb" works on Linux only. Windows has its own switch: the policy "All Removable Storage classes: Deny all access" under Computer Configuration, Administrative Templates, System, Removable Storage Access`)
	default:
		errorf(`"1sec usb" works on Linux only. On a Mac, device management can block external disks`)
	}
	b := usbBlocker{reload: func() error {
		_, err := runSystemTool("udevadm", "control", "--reload")
		return err
	}}
	if word == "status" {
		if err := b.status(os.Stdout); err != nil {
			errorf("%v", err)
		}
		return
	}
	if word == "allow" {
		if !isAdministrator() {
			errorf("%s", needsAdministrator)
		}
		was, err := b.allow()
		if err != nil {
			errorf("%v", err)
		}
		if !was {
			fmt.Println("There was no block.")
			return
		}
		fmt.Printf("%s USB storage works again.\n", green("✓"))
		return
	}
	cfg, err := core.LoadConfig(envConfig(*configPath))
	if err != nil {
		errorf("loading config: %v", err)
	}
	stay, err := b.connected()
	if err != nil {
		errorf("%v", err)
	}
	stay = slices.DeleteFunc(stay, func(d usbStorage) bool { return d.blocked })
	showUSBPlan(os.Stdout, stay)
	if on, err := b.active(); err != nil {
		errorf("%v", err)
	} else if on {
		fmt.Println("\nA block is on already. This one takes its place, so only the devices above stay allowed.")
	}
	switch {
	case cfg.Enforcement.GetDryRun():
		fmt.Println("\nNothing was changed, because enforcement.dry_run is on.")
		return
	case !*yes:
		fmt.Println("\nNothing was changed. Add --yes to do it.")
		return
	case !isAdministrator():
		errorf("%s", needsAdministrator)
	}
	if err := b.block(stay); err != nil {
		errorf("%v", err)
	}
	fmt.Printf("\n%s New USB storage is blocked. To end it: sudo 1sec usb allow\n", green("✓"))
}
