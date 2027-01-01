package main

import (
	"context"
	"flag"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"time"
)

func cmdExposure(args []string) {
	if len(args) > 0 && args[0] == "versions" {
		if info, err := os.Stdin.Stat(); err != nil || info.Mode()&os.ModeCharDevice != 0 {
			errorf("exposure versions reads saved component pages from standard input")
			return
		}
		if err := runVersionLookup(args[1:], os.Stdin, os.Stdout); err != nil {
			if err == errRolloutUnconfirmed {
				os.Exit(2)
			}
			errorf("%v", err)
		}
		return
	}
	if len(args) > 0 && args[0] == "update" {
		if err := updateExposureData(args[1:], os.Stdout); err != nil {
			errorf("%v", err)
		}
		return
	}
	fs := flag.NewFlagSet("exposure", flag.ExitOnError)
	cfg := fs.String("config", "configs/default.yaml", "Engine configuration")
	profile := fs.String("profile", "", "Named profile to use")
	key := fs.String("api-key", "", "API key for authentication")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	view := fs.String("view", "summary", "summary, findings or components")
	asset := fs.String("asset", "", "Enrolled asset ID")
	status := fs.String("status", "", "Finding status")
	offset := fs.Int("offset", 0, "Page offset")
	limit := fs.Int("limit", 50, "Page size, 1 to 100")
	explain := fs.String("explain", "", "Preview the allowed advisory explanation route for a finding")
	rev := fs.String("revision", "", "Current finding revision")
	allow := fs.Bool("allow-public-facts", false, "Authorize a one-time provider explanation of public advisory facts")
	provider := fs.String("provider", "", "Expected configured provider for this request")
	model := fs.String("model", "", "Expected configured model for this request")
	fs.Parse(args)
	if fs.NArg() != 0 {
		errorf("unexpected exposure arguments; see 1sec help exposure")
	}
	if *explain != "" {
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "view", "asset", "status", "limit", "offset":
				errorf("--%s cannot be used with --explain", f.Name)
			}
		})
		c := resolveProfile(*profile, envConfig(*cfg))
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := explainExposureCLI(ctx, os.Stdout, apiBase(c, envHost(*host), envPort(*port)), resolveAPIKey(*key, c), *explain, *rev, *provider, *model, *allow); err != nil {
			errorf("%v", err)
		}
		return
	}
	if *rev != "" || *allow || *provider != "" || *model != "" {
		errorf("explanation options require --explain and --revision")
	}
	path := "/api/v1/exposure"
	if *offset < 0 || *limit < 1 || *limit > 100 {
		errorf("invalid page")
	}
	switch *view {
	case "summary":
		if *asset != "" || *status != "" || *offset != 0 {
			errorf("filters require a paged view")
		}
	case "findings", "components":
		q := url.Values{"limit": {strconv.Itoa(*limit)}, "offset": {strconv.Itoa(*offset)}}
		if *asset != "" {
			q.Set("asset", *asset)
		}
		if *status != "" {
			q.Set("status", *status)
		}
		path += "/" + *view + "?" + q.Encode()
	default:
		errorf("unknown exposure view")
	}
	c := resolveProfile(*profile, envConfig(*cfg))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	body, err := monitorViewReader(apiBase(c, envHost(*host), envPort(*port)), resolveAPIKey(*key, c))(ctx, path)
	if err != nil {
		errorf("%v", err)
	}
	fmt.Println(string(body))
}
