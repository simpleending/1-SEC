package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/1sec-project/1sec/internal/modules/deepfake"
)

// maxMediaFile bounds the memory of one check.
const maxMediaFile = 512 << 20

// cmdCheckMedia shows what a picture, recording or video says about its origin.
func cmdCheckMedia(args []string) {
	f := newThingFlags("media")
	path, asJSON := f.read(args, "1sec check media <file>")
	origin, err := checkMedia(path, f.shieldSettings())
	if err != nil {
		errorf("%v", err)
	}
	writeMediaOrigin(os.Stdout, origin, asJSON)
	if origin.Credential == "changed_after_signing" {
		os.Exit(1)
	}
}

func checkMedia(path string, settings map[string]any) (deepfake.MediaOrigin, error) {
	checker, err := deepfake.NewMediaChecker(settings)
	if err != nil {
		return deepfake.MediaOrigin{}, err
	}
	info, err := os.Stat(path)
	switch {
	case err != nil:
		return deepfake.MediaOrigin{}, err
	case !info.Mode().IsRegular():
		return deepfake.MediaOrigin{}, fmt.Errorf("%s is not a file", path)
	case info.Size() > maxMediaFile:
		return deepfake.MediaOrigin{}, fmt.Errorf("%s is larger than %d MB, which is the limit of this check", path, maxMediaFile>>20)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return deepfake.MediaOrigin{}, err
	}
	return checker.Check(raw), nil
}

func writeMediaOrigin(w io.Writer, o deepfake.MediaOrigin, asJSON bool) {
	if asJSON {
		data, _ := json.MarshalIndent(o, "", "  ")
		fmt.Fprintln(w, string(data))
		return
	}
	fmt.Fprintf(w, "File type: %s\n", o.Format)
	switch o.Credential {
	case "none":
		fmt.Fprintln(w, "Content Credentials: none")
	case "trusted":
		fmt.Fprintf(w, "Content Credentials: %s, signed by %q, whom your trust anchors vouch for\n", green("intact"), o.Signer)
	case "intact_signer_not_trusted":
		fmt.Fprintf(w, "Content Credentials: intact, but the signer %q is not trusted: %s\n", o.Signer, o.Detail)
	case "changed_after_signing":
		fmt.Fprintf(w, "Content Credentials: %s: %s\n", red("do not match the file"), o.Detail)
	default:
		fmt.Fprintf(w, "Content Credentials: %s: %s\n", yellow("unknown"), o.Detail)
	}
	if o.AI == "no" {
		fmt.Fprintln(w, "Declared as AI-made: no mark found")
		fmt.Fprintln(w, "\nMost AI-made files carry no mark. No mark does not mean that the file is real.")
		return
	}
	what := "yes"
	if o.AI == "part" {
		what = "yes, a part of it"
	}
	if o.Maker != "" {
		what += fmt.Sprintf(", with %q", o.Maker)
	}
	fmt.Fprintf(w, "Declared as AI-made: %s\nWhere it stands: %s\n", yellow(what), o.Proof)
	fmt.Fprintln(w, "\nThe mark says how the file was made. It does not say that somebody wants to deceive.")
}
