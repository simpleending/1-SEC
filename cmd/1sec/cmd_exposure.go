package main

import (
	"flag"
	"fmt"
	"net/url"
	"strconv"
	"time"
)

func cmdExposure(args []string) {
	fs := flag.NewFlagSet("exposure", flag.ExitOnError)
	cfg := fs.String("config", "configs/default.yaml", "Engine configuration")
	host := fs.String("host", "", "API host")
	port := fs.Int("port", 0, "API port")
	view := fs.String("view", "summary", "summary, findings or components")
	asset := fs.String("asset", "", "Enrolled asset ID")
	status := fs.String("status", "", "Finding status")
	offset := fs.Int("offset", 0, "Page offset")
	limit := fs.Int("limit", 50, "Page size, 1 to 100")
	fs.Parse(args)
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
	c := envConfig(*cfg)
	body, err := readOperatorStatus(apiBase(c, envHost(*host), envPort(*port))+path, resolveAPIKey("", c), 10*time.Second)
	if err != nil {
		errorf("%v", err)
	}
	fmt.Println(string(body))
}
