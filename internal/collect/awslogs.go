package collect

import (
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/rs/zerolog"
)

// AWSLogsCollector reads the files that CloudTrail and GuardDuty put into an S3
// bucket, such as AWSLogs/<account>/CloudTrail/<region>/2027/01/31/<name>.json.gz.
// It lists and reads, and nothing else. Every record becomes the same event as
// with the json collector.
//
// Config:
//
//	type: aws_s3
//	log_path: "s3://my-trail-bucket/AWSLogs/"
//	region: eu-west-1  (where the bucket is)
//	roles: []  (sign in with these roles; {account} in log_path is the account of each)
//
// Environment: the same keys as AWSPostureCollector.
//
// Delivery is at least once: a stop in the middle of a file reads it again.
type AWSLogsCollector struct {
	pollLoop
	target, region, tag string
	bucket, prefix      string
	role                core.AWSRole  // or empty
	turn                chan struct{} // shared by the accounts of one source, or nil
	signIn              *awsSignIn
	client              *http.Client
	endpoint            string // tests only
	now                 func() time.Time
	records             *JSONLogCollector
	stateFile           string
	state               awsLogsState
	days                []string // folders that hold one folder for each year
	daysAt              time.Time
}

type awsLogsState struct {
	Version int       `json:"version"`
	Since   time.Time `json:"since"` // every older file was handled
	// Done are the files since then that were handled, with the time of each.
	Done map[string]time.Time `json:"done"`
}

const (
	awsLogsVersion   = 1
	awsLogsInterval  = 5 * time.Minute  // CloudTrail delivers about this often, and each list costs a little
	awsLogsOverlap   = 15 * time.Minute // a list can show a file later than one with a newer time
	awsLogsLate      = 6 * time.Hour    // a file can stand in the folder of the day before
	awsLogsMaxBehind = 7 * 24 * time.Hour
	awsLogsFolders   = time.Hour // a new account or region is found after this time
	awsLogsMaxDays   = 2000
	awsLogsMaxFiles  = 200000
	awsLogsSave      = 50 // files between two saves
)

var awsYearRX = regexp.MustCompile(`(^|/)[0-9]{4}/$`)

func NewAWSLogsCollector(target, region, tag string) *AWSLogsCollector {
	tag = cmp.Or(tag, "aws_s3")
	client := core.NewAuthenticatedHTTPClient(2 * time.Minute)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &AWSLogsCollector{
		pollLoop: pollLoop{interval: awsLogsInterval, pause: oktaCatchUpPause}, target: strings.TrimSpace(target), region: region, tag: tag,
		client: client, now: time.Now, records: NewJSONLogCollector("", tag), state: awsLogsState{Done: map[string]time.Time{}},
	}
}

func (c *AWSLogsCollector) Name() string { return "aws_s3:" + c.target + ofAccount(c.role) }

func (c *AWSLogsCollector) useCheckpointDir(dir string) {
	if dir != "" {
		hash := sha256.Sum256([]byte(c.target + "\x00" + c.tag))
		c.stateFile = filepath.Join(dir, fmt.Sprintf("aws-s3-%x.json", hash[:16]))
	}
}

func (c *AWSLogsCollector) prepare() error {
	path, ok := strings.CutPrefix(c.target, "s3://")
	c.bucket, c.prefix, _ = strings.Cut(path, "/")
	if !ok || !awsBucketRX.MatchString(c.bucket) || len(c.prefix) > 512 || strings.ContainsAny(c.prefix, "*?\\") {
		return errors.New("aws_s3 needs a bucket and a folder in log_path, such as s3://my-trail-bucket/AWSLogs/")
	}
	if c.prefix != "" && !strings.HasSuffix(c.prefix, "/") {
		c.prefix += "/"
	}
	if regions, err := parseAWSRegions(c.region); err != nil || len(regions) != 1 {
		return errors.New("aws_s3 needs the region of the bucket in region, such as eu-west-1. China and GovCloud are not supported")
	}
	if c.signIn == nil {
		c.signIn = newAWSSignIn(c.region)
	}
	if err := c.signIn.start(); err != nil {
		return err
	}
	if err := loadPollState(c.stateFile, &c.state); err != nil {
		return fmt.Errorf("aws_s3: %w", err)
	}
	if c.state.Version != 0 && c.state.Version != awsLogsVersion {
		return errors.New("the aws_s3 checkpoint comes from another version of 1-SEC; move it away to start again")
	}
	if c.state.Done == nil {
		c.state.Done = map[string]time.Time{}
	}
	return nil
}

func (c *AWSLogsCollector) Start(ctx context.Context, bus *core.EventBus, logger zerolog.Logger) error {
	if err := c.prepare(); err != nil {
		return err
	}
	logger.Info().Str("source", c.Name()).Str("sign_in", c.signIn.used()).Msg("reading AWS log files")
	c.pollLoop.start(ctx, func(ctx context.Context) string {
		leave, ok := takeTurn(ctx, c.turn)
		if !ok {
			return "stopped"
		}
		defer leave()
		return c.poll(ctx, bus.PublishEvent, logger)
	})
	return nil
}

type awsLogFile struct {
	key  string
	at   time.Time
	size int64
}

func (c *AWSLogsCollector) poll(ctx context.Context, publish func(*core.SecurityEvent) error, logger zerolog.Logger) (state string) {
	now := c.now().UTC()
	logger = logger.With().Str("source", c.Name()).Logger()
	defer func() {
		if ctx.Err() != nil {
			state = "stopped"
		}
	}()
	save := func() bool {
		c.state.Version = awsLogsVersion
		err := savePollState(c.stateFile, c.state)
		if err != nil {
			logger.Error().Err(err).Msg("the place in the bucket cannot be saved; events may repeat after a restart")
		}
		return err == nil
	}
	if c.state.Since.IsZero() {
		c.state.Since = now.Add(-awsLogsOverlap)
		save() // so an outage at the start leaves no gap
	}
	if c.state.Since.After(now.Add(5 * time.Minute)) {
		logger.Error().Msg("the clock is behind the last AWS log file read; waiting for the right time")
		return "clock_behind"
	}
	if oldest := now.Add(-awsLogsMaxBehind); c.state.Since.Before(oldest) {
		logger.Error().Time("from", c.state.Since).Time("to", oldest).Msg("the engine was away for more than 7 days; the AWS log files of this time are not read")
		c.state.Since = oldest
	}
	files, err := c.newFiles(ctx, now)
	if err != nil {
		if ctx.Err() == nil {
			logger.Error().Err(err).Msg(awsLogsHint(err, "the AWS log files cannot be listed"))
		}
		return "fetch_failed"
	}
	if len(c.days) == 0 {
		logger.Warn().Msg("no folders with log files were found; check the bucket and the folder in log_path")
		return "partial_response"
	}

	state = "current"
	handled := func(upTo time.Time) {
		// A file is done for good when all files up to its time were listed.
		if limit := now.Add(-awsLogsOverlap); upTo.After(limit) {
			upTo = limit
		}
		if upTo.After(c.state.Since) {
			c.state.Since = upTo
			maps.DeleteFunc(c.state.Done, func(_ string, at time.Time) bool { return at.Before(upTo) })
		}
		if !save() && state == "current" {
			state = "checkpoint_failed"
		}
	}
	for n, file := range files {
		err := c.readFile(ctx, file, publish, logger)
		var refused *awsCallError
		switch {
		case ctx.Err() != nil || errors.Is(err, errNotPublished):
			handled(file.at)
			return "publish_failed"
		case errors.As(err, &refused) && refused.status != http.StatusNotFound && refused.code != "InvalidObjectState", errors.Is(err, errNoAnswer):
			logger.Error().Err(err).Msg(awsLogsHint(err, "an AWS log file cannot be read; 1-SEC tries again"))
			handled(file.at)
			return "fetch_failed"
		case err != nil: // gone, in an archive, or not in the form that we know: waiting does not help
			state = "partial_response"
			logger.Warn().Err(err).Str("file", file.key).Msg("the rest of this AWS log file could not be read")
		}
		c.state.Done[file.key] = file.at
		if n%awsLogsSave == awsLogsSave-1 {
			handled(file.at)
		}
	}
	handled(now)
	return state
}

func awsLogsHint(err error, what string) string {
	var refused *awsCallError
	switch {
	case roleRefused(err):
		return what + "; " + roleRefusedHint
	case !errors.As(err, &refused):
		return what
	case refused.status == http.StatusMovedPermanently || refused.code == "AuthorizationHeaderMalformed" || refused.code == "PermanentRedirect":
		return what + "; the bucket is in another region than the setting says"
	case refused.denied() && refused.call != callAssumeRole:
		return what + "; the keys need s3:ListBucket for the bucket, s3:GetObject for its files, and kms:Decrypt if a KMS key of your own protects them"
	}
	return what
}

// newFiles lists what came since the last time, oldest first.
func (c *AWSLogsCollector) newFiles(ctx context.Context, now time.Time) ([]awsLogFile, error) {
	if len(c.days) == 0 || now.Sub(c.daysAt) >= awsLogsFolders || now.Before(c.daysAt) {
		days, err := c.findDays(ctx)
		if err != nil {
			return nil, err
		}
		c.days, c.daysAt = days, now
	}
	var files []awsLogFile
	for _, at := range c.days {
		for day := c.state.Since.Add(-awsLogsLate); ; day = day.AddDate(0, 0, 1) {
			if day.Format(time.DateOnly) > now.Format(time.DateOnly) {
				break
			}
			_, found, err := c.list(ctx, at+day.Format("2006/01/02/"), false, func(f awsLogFile) bool {
				_, done := c.state.Done[f.key]
				return !done && !f.at.Before(c.state.Since) && f.size > 0 && (strings.HasSuffix(f.key, ".gz") || strings.HasSuffix(f.key, ".json") || strings.HasSuffix(f.key, ".jsonl"))
			})
			if err != nil {
				return nil, err
			}
			if files = append(files, found...); len(files) > awsLogsMaxFiles {
				return nil, fmt.Errorf("more than %d new files; name a smaller folder in log_path", awsLogsMaxFiles)
			}
		}
	}
	slices.SortFunc(files, func(a, b awsLogFile) int { return cmp.Or(a.at.Compare(b.at), strings.Compare(a.key, b.key)) })
	return files, nil
}

// findDays looks for the folders under which AWS makes one folder for each year.
func (c *AWSLogsCollector) findDays(ctx context.Context) ([]string, error) {
	var out []string
	next := []string{c.prefix}
	for range 8 { // organization, account, service and region, behind a folder of your own
		var deeper []string
		for _, at := range next {
			folders, _, err := c.list(ctx, at, true, func(awsLogFile) bool { return false })
			if err != nil {
				return nil, err
			}
			if slices.ContainsFunc(folders, awsYearRX.MatchString) {
				out = append(out, at)
				continue
			}
			for _, folder := range folders {
				// Checksums of the other files, settings, and traffic: no records of ours.
				switch name := folder[strings.LastIndexByte(strings.TrimSuffix(folder, "/"), '/')+1:]; name {
				case "CloudTrail-Digest/", "Config/", "vpcflowlogs/", "elasticloadbalancing/", "WAFLogs/", "route53resolver/", "vpcdnsquerylogs/":
				default:
					deeper = append(deeper, folder)
				}
			}
			if len(out)+len(deeper) > awsLogsMaxDays {
				return nil, fmt.Errorf("more than %d folders of accounts and regions; name a smaller folder in log_path", awsLogsMaxDays)
			}
		}
		if next = deeper; len(next) == 0 {
			break
		}
	}
	return out, nil
}

// list reads one folder. It returns its folders, or the files that want takes.
func (c *AWSLogsCollector) list(ctx context.Context, folder string, folders bool, want func(awsLogFile) bool) (below []string, files []awsLogFile, err error) {
	const call awsCall = "s3:ListBucket"
	query := url.Values{"list-type": {"2"}, "prefix": {folder}, "encoding-type": {"url"}}
	if folders {
		query.Set("delimiter", "/")
	}
	for range awsLogsMaxFiles / 1000 {
		body, err := c.get(ctx, call, "", query)
		if err != nil {
			return nil, nil, err
		}
		data, err := core.ReadBoundedResponse(body, awsMaxBodyBytes)
		_ = body.Close()
		if err != nil {
			return nil, nil, fmt.Errorf("%s: %w: %w", call, errNoAnswer, err)
		}
		var page struct {
			XMLName xml.Name `xml:"ListBucketResult"`
			More    bool     `xml:"IsTruncated"`
			Next    string   `xml:"NextContinuationToken"`
			Files   []struct {
				Key  string    `xml:"Key"`
				At   time.Time `xml:"LastModified"`
				Size int64     `xml:"Size"`
			} `xml:"Contents"`
			Folders []struct {
				Prefix string `xml:"Prefix"`
			} `xml:"CommonPrefixes"`
		}
		if err := xml.Unmarshal(data, &page); err != nil {
			return nil, nil, fmt.Errorf("%s: unreadable response", call)
		}
		for _, f := range page.Folders {
			if name, err := url.QueryUnescape(f.Prefix); err == nil {
				below = append(below, name)
			}
		}
		for _, f := range page.Files {
			key, err := url.QueryUnescape(f.Key)
			if one := (awsLogFile{key, f.At, f.Size}); err == nil && want(one) {
				files = append(files, one)
			}
		}
		if !page.More {
			return below, files, nil
		}
		if page.Next == "" || page.Next == query.Get("continuation-token") {
			return nil, nil, fmt.Errorf("%s: paging did not advance", call)
		}
		query.Set("continuation-token", page.Next)
	}
	return nil, nil, fmt.Errorf("%s: the folder %s has too many files", call, folder)
}

var (
	errNotPublished = errors.New("an event could not be handed on")
	errNoAnswer     = errors.New("no complete answer")
)

// get makes one signed request. The caller closes the body.
func (c *AWSLogsCollector) get(ctx context.Context, call awsCall, key string, query url.Values) (io.ReadCloser, error) {
	host := "s3." + c.region + ".amazonaws.com"
	at, err := url.Parse(cmp.Or(c.endpoint, "https://"+host))
	if err != nil {
		return nil, err
	}
	at.Path, at.RawPath = "/"+c.bucket, "/"+c.bucket
	if key != "" {
		at.Path += "/" + key
		at.RawPath += "/" + strings.ReplaceAll(strings.ReplaceAll(url.QueryEscape(key), "%2F", "/"), "+", "%20")
	}
	at.RawQuery = strings.ReplaceAll(query.Encode(), "+", "%20") // what SigV4 signs
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, at.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Host = host
	creds, err := c.signIn.keys(ctx)
	if err != nil {
		return nil, fmt.Errorf("%s: %w: %w", call, errNoAnswer, err)
	}
	signAWS(req, nil, creds, c.region, "s3", time.Now())
	resp, err := c.client.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err // without the address
		}
		return nil, fmt.Errorf("%s: %w: %w", call, errNoAnswer, err)
	}
	if resp.StatusCode != http.StatusOK {
		defer resp.Body.Close()
		data, _ := core.ReadBoundedResponse(resp.Body, 64<<10)
		refused := &awsCallError{call: call, status: resp.StatusCode, code: awsErrorCode(resp.Header, data)}
		if refused.ended() {
			c.signIn.forget(creds)
		}
		return nil, refused
	}
	return resp.Body, nil
}

func (c *AWSLogsCollector) readFile(ctx context.Context, file awsLogFile, publish func(*core.SecurityEvent) error, logger zerolog.Logger) error {
	if file.size > maxPackedFile {
		return errors.New("the file is too large")
	}
	body, err := c.get(ctx, "s3:GetObject", file.key, nil)
	if err != nil {
		return err
	}
	defer body.Close()
	packed, err := core.ReadBoundedResponse(body, maxPackedFile)
	if err != nil {
		return fmt.Errorf("%w: %w", errNoAnswer, err)
	}
	limit := &io.LimitedReader{R: bytes.NewReader(packed), N: maxUnpackedFile}
	if bytes.HasPrefix(packed, []byte("\x1f\x8b")) {
		unpacked, err := gzip.NewReader(limit.R)
		if err != nil {
			return err
		}
		defer unpacked.Close()
		limit.R = unpacked
	}
	publish = shortened(publish, logger)
	failed := false
	send := func(event *core.SecurityEvent) bool {
		failed = publish(event) != nil
		return !failed
	}
	reader, left := recordReader{in: bufio.NewReaderSize(limit, 64<<10)}, 0
	for records := 0; ; records++ {
		text, err := reader.next()
		switch {
		case ctx.Err() != nil:
			return ctx.Err()
		case err != nil && err != errTooLong && limit.N <= 0:
			return errors.New("the file is too large when unpacked")
		case err == io.EOF && left > 0:
			return fmt.Errorf("%d records were left out, because they are unknown, too long or too many", left)
		case err == io.EOF:
			return nil
		case err == errTooLong || records >= maxListRecords:
			left++
			continue
		case err != nil:
			return err
		}
		var raw map[string]any
		if json.Unmarshal(text, &raw) != nil || !c.records.publish(ctx, raw, text, send) {
			if failed {
				return errNotPublished
			}
			left++
		}
	}
}
