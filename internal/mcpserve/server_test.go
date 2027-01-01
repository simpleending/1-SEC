package mcpserve

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testServer() *Server {
	tool := func(name string, call func(context.Context, json.RawMessage) (string, error)) Tool {
		return Tool{Name: name, Title: "T", Description: "D", Input: json.RawMessage(`{"type":"object","additionalProperties":false}`), Call: call}
	}
	return &Server{Name: "test", Version: "1", Instructions: "read", CallTime: time.Second, Tools: []Tool{
		tool("echo", func(_ context.Context, a json.RawMessage) (string, error) { return "got <" + string(a) + ">\n2", nil }),
		tool("bad", func(context.Context, json.RawMessage) (string, error) { return "", errors.New("broken") }),
		tool("slow", func(ctx context.Context, _ json.RawMessage) (string, error) { <-ctx.Done(); return "", ctx.Err() }),
	}}
}

// talk sends lines and gives the answers by their ID.
func talk(t *testing.T, s *Server, lines ...string) map[string]map[string]any {
	t.Helper()
	var out strings.Builder
	if err := s.Run(context.Background(), strings.NewReader(strings.Join(lines, "\n")), &out); err != nil {
		t.Fatal(err)
	}
	answers := map[string]map[string]any{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if line == "" {
			continue
		}
		var a map[string]any
		if err := json.Unmarshal([]byte(line), &a); err != nil || a["jsonrpc"] != "2.0" {
			t.Fatalf("no message: %q", line)
		}
		id := fmt.Sprint(a["id"])
		if answers[id] != nil {
			t.Errorf("two answers for %s", id)
		}
		answers[id] = a
	}
	return answers
}

func modern(id any, method, more string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%v,"method":%q,"params":{%s"_meta":{%q:"2026-07-28",%q:{}}}}`, id, method, more, metaVersion, metaClient)
}

func code(a map[string]any) any {
	e, _ := a["error"].(map[string]any)
	return e["code"]
}

func result(a map[string]any) map[string]any {
	r, _ := a["result"].(map[string]any)
	return r
}

func text(a map[string]any) string {
	content, _ := result(a)["content"].([]any)
	if len(content) != 1 {
		return ""
	}
	return content[0].(map[string]any)["text"].(string)
}

// A client that stopped reading must not keep the program for ever, whether it
// closed the input or not, and whether more requests wait or not.
func TestClientThatDoesNotRead(t *testing.T) {
	for name, closes := range map[string]bool{"input closed": true, "input open": false} {
		t.Run(name, func(t *testing.T) {
			s := testServer()
			s.unread = 50 * time.Millisecond
			in, send := io.Pipe()
			_, out := io.Pipe() // nobody reads, so each write hangs
			end := make(chan error, 1)
			go func() { end <- s.Run(context.Background(), in, out) }()
			go func() {
				fmt.Fprintln(send, modern(1, "tools/call", `"name":"echo",`))
				if closes {
					_ = send.Close()
				}
				fmt.Fprintln(send, modern(2, "tools/list", ""))
			}()
			select {
			case err := <-end:
				if !errors.Is(err, errUnread) {
					t.Error(err)
				}
			case <-time.After(20 * time.Second):
				t.Error("it still waits")
			}
		})
	}
}

func TestClientWithoutHandshake(t *testing.T) {
	a := talk(t, testServer(),
		modern(1, "server/discover", ""), modern(2, "tools/list", ""), modern(`"x"`, "tools/call", `"name":"echo","arguments":{"a":1},`),
		modern(4, "tools/call", `"name":"bad",`), modern(5, "tools/call", `"name":"none",`), modern(6, "ping", ""), modern(7, "initialize", ""),
		modern(8, "resources/list", ""), strings.Replace(modern(9, "tools/list", ""), "2026-07-28", "2099-01-01", 1),
		strings.Replace(modern(10, "tools/list", ""), metaClient, "other", 1), modern(11, "tools/list", `"cursor":"x",`))
	for id, want := range map[string]any{"5": -32602., "6": -32601., "7": -32601., "8": -32601., "9": -32022., "10": -32602., "11": -32602.} {
		if code(a[id]) != want {
			t.Errorf("%s: %v", id, a[id])
		}
	}
	for _, id := range []string{"1", "2", "x", "4"} {
		r := result(a[id])
		meta, _ := r["_meta"].(map[string]any)
		if r["resultType"] != "complete" || meta[metaServer] == nil {
			t.Errorf("%s: %v", id, a[id])
		}
	}
	if r := result(a["1"]); r["supportedVersions"].([]any)[0] != current || r["cacheScope"] == nil || r["ttlMs"] == nil || r["capabilities"] == nil {
		t.Error(r)
	}
	tools := result(a["2"])["tools"].([]any)
	first := tools[0].(map[string]any)
	if len(tools) != 3 || first["name"] != "echo" || first["annotations"].(map[string]any)["readOnlyHint"] != true || first["inputSchema"] == nil {
		t.Error(tools)
	}
	if text(a["x"]) != "got <{\"a\":1}>\n2" || result(a["x"])["isError"] != false {
		t.Error(a["x"])
	}
	if text(a["4"]) != "broken" || result(a["4"])["isError"] != true {
		t.Error(a["4"])
	}
	if data := a["9"]["error"].(map[string]any)["data"].(map[string]any); data["requested"] != "2099-01-01" || len(data["supported"].([]any)) != 5 {
		t.Error(data)
	}
}

func TestClientWithHandshake(t *testing.T) {
	start := func(version string) string {
		return `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + version + `","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`
	}
	for asked, want := range map[string]string{"2025-11-25": "2025-11-25", "2025-06-18": "2025-06-18", "2024-11-05": "2024-11-05", "1999-01-01": "2025-11-25", "2026-07-28": "2025-11-25"} {
		a := talk(t, testServer(), start(asked), `{"jsonrpc":"2.0","method":"notifications/initialized"}`, `{"jsonrpc":"2.0","id":2,"method":"ping"}`,
			`{"jsonrpc":"2.0","id":3,"method":"tools/list"}`, `{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo"}}`, `{"jsonrpc":"2.0","id":5,"method":"server/discover"}`)
		if len(a) != 5 || result(a["1"])["protocolVersion"] != want || result(a["1"])["serverInfo"] == nil || result(a["2"]) == nil || len(result(a["2"])) != 0 ||
			result(a["3"])["tools"] == nil || text(a["4"]) != "got <{}>\n2" || code(a["5"]) != -32601. || result(a["3"])["resultType"] != nil {
			t.Errorf("%s: %v", asked, a)
		}
	}
	if a := talk(t, testServer(), `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`); code(a["1"]) != -32602. {
		t.Error("a list without any version:", a)
	}
}

func TestSeveralMessagesOnOneLine(t *testing.T) {
	list := `[{"jsonrpc":"2.0","id":2,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/x"},{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo"}}]`
	for version, want := range map[string]int{withLists: 2, "2025-06-18": 0} {
		var out strings.Builder
		in := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + version + `"}}` + "\n" + list
		if err := testServer().Run(context.Background(), strings.NewReader(in), &out); err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		var answers []any
		_ = json.Unmarshal([]byte(lines[1]), &answers)
		if len(lines) != 2 || len(answers) != want {
			t.Errorf("%s: %q", version, lines)
		}
	}
}

func TestWrongMessages(t *testing.T) {
	for line, want := range map[string]any{
		`{"jsonrpc":`: -32700., `nothing`: -32700., `"text"`: -32600., `[]`: -32600., `[1`: -32700., `{"id":null,"method":"ping"}`: -32600.,
		`{"id":{},"method":"ping"}`: -32600., `{"id":true,"method":"ping"}`: -32600., `{"id":1,"method":5}`: -32600.,
		strings.Repeat("x", maxLine+1): -32600.,
	} {
		a := talk(t, testServer(), line, `{"jsonrpc":"2.0","id":9,"method":"ping"}`)
		if code(a["<nil>"]) != want {
			t.Errorf("%.40q: %v", line, a)
		}
		if result(a["9"]) == nil {
			t.Errorf("%.40q ended the session", line)
		}
	}
	for params, want := range map[string]any{`[]`: -32602., `{"name":""}`: -32602., `{"name":"echo","arguments":[]}`: -32602., `{"name":"echo","arguments":null}`: nil} {
		a := talk(t, testServer(), `{"id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}`, `{"id":2,"method":"tools/call","params":`+params+`}`)
		if code(a["2"]) != want {
			t.Errorf("%s: %v", params, a["2"])
		}
	}
}

func TestSlowAndCancelledCalls(t *testing.T) {
	s := testServer()
	s.CallTime = 50 * time.Millisecond
	a := talk(t, s, modern(1, "tools/call", `"name":"slow",`))
	if !strings.Contains(text(a["1"]), "no answer within 50ms") || result(a["1"])["isError"] != true {
		t.Error(a)
	}

	s.CallTime = time.Minute
	started := make(chan bool)
	s.Tools[2].Call = func(ctx context.Context, _ json.RawMessage) (string, error) {
		started <- true
		<-ctx.Done()
		return "", ctx.Err()
	}
	in, send := io.Pipe()
	read, out := io.Pipe()
	end := make(chan error, 1)
	go func() { end <- s.Run(context.Background(), in, out); out.Close() }()
	fmt.Fprintln(send, modern(7, "tools/call", `"name":"slow",`))
	<-started
	fmt.Fprintln(send, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":"7"}}`) // the text 7 is another ID
	fmt.Fprintln(send, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7}}`)
	go func() { fmt.Fprintln(send, modern(8, "tools/call", `"name":"echo",`)); send.Close() }()
	lines := bufio.NewScanner(read)
	var got []string
	for lines.Scan() {
		got = append(got, lines.Text())
	}
	if err := <-end; err != nil || len(got) != 1 || !strings.Contains(got[0], `"id":8`) {
		t.Error("a cancelled call gets no answer:", err, got)
	}
}

func TestTooManyCalls(t *testing.T) {
	s := testServer()
	var ran atomic.Int32
	s.Tools[0].Call = func(context.Context, json.RawMessage) (string, error) { ran.Add(1); return "", nil }
	lines := make([]string, maxPerMin+5)
	for i := range lines {
		lines[i] = modern(i, "tools/call", `"name":"echo",`)
	}
	a := talk(t, s, lines...)
	refused := 0
	for _, one := range a {
		if strings.Contains(text(one), "too many calls") {
			refused++
		}
	}
	if len(a) != len(lines) || refused < 5 || int(ran.Load())+refused != len(lines) {
		t.Errorf("%d answers, %d ran, %d refused", len(a), ran.Load(), refused)
	}

	var most, now atomic.Int32
	s.Tools[0].Call = func(context.Context, json.RawMessage) (string, error) {
		if n := now.Add(1); n > most.Load() {
			most.Store(n)
		}
		time.Sleep(5 * time.Millisecond)
		now.Add(-1)
		return "", nil
	}
	talk(t, s, lines[:20]...)
	if most.Load() > maxAtOnce {
		t.Error("calls at once:", most.Load())
	}
	// The same ID twice would leave the client without knowing which answer is which.
	s.Tools[2].Call = func(ctx context.Context, _ json.RawMessage) (string, error) {
		time.Sleep(50 * time.Millisecond)
		return "", nil
	}
	var out strings.Builder
	_ = s.Run(context.Background(), strings.NewReader(modern(1, "tools/call", `"name":"slow",`)+"\n"+modern(1, "tools/call", `"name":"slow",`)), &out)
	if !strings.Contains(out.String(), "-32600") {
		t.Error(out.String())
	}
}

type closed struct{}

func (closed) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestOutputThatIsGoneEndsTheServer(t *testing.T) {
	in, send := io.Pipe()
	defer send.Close()
	go fmt.Fprintln(send, `{"jsonrpc":"2.0","id":1,"method":"ping"}`)
	if err := testServer().Run(context.Background(), in, closed{}); !errors.Is(err, io.ErrClosedPipe) {
		t.Error(err)
	}
}
