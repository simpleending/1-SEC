# Watch, limit and pause AI agents

1-SEC can look at the tool calls of an AI assistant before they run. There are two ways in:

| Way | For | What it sees |
|---|---|---|
| `1sec agent-hook` | Claude Code, Codex and Cursor | Every tool call for which the assistant starts its hook |
| `1sec mcp-gateway` | Any MCP client that starts a local server by a command | The tools of that one server |

Both ask the running engine. The [role policy](optional-checks.md#limit-agent-tools-by-role) says what each agent may do. To find the assistants and MCP servers on a computer first, use [`1sec check --ai-tools`](host-check.md).

Both only see calls that go through them. An agent that runs as your user can read your files, so it can also read the local 1-SEC key, edit the settings that start the hook, or resume itself. For a hard limit, run the agent as another user, in a container or on another computer.

## Hook for an assistant

The hook only watches by default. It reports each call and never refuses one, except for an agent that you pause.

1. Start the engine with `1sec up`.
2. Print the lines for your assistant:

   ```sh
   1sec agent-hook --agent claude-code --print
   ```

   Use `codex` or `cursor` for the others.
3. Add the lines to the file that the command names. 1-SEC does not change the settings of an assistant.
4. Use the assistant once, then run `1sec agents`. The session must be in the list.

To refuse calls outside the role policy, print the lines again with `--enforce`. The assistant gets the reason as text.

### Ask a person about a call

With `ask: true`, the [role policy](optional-checks.md#limit-agent-tools-by-role) lets a person decide about each call of a tool. This needs `--enforce`, and an assistant that can ask:

| Where | Can ask |
|---|---|
| Claude Code | Yes, in its own permission prompt |
| Cursor | Only in the events `beforeShellExecution` and `beforeMCPExecution`. Cursor does not follow the answer `ask` in `preToolUse`, the event that `--print` uses |
| Codex | No. It reads the answer `ask`, reports an error and lets the call run, so 1-SEC never sends it |
| `1sec mcp-gateway` | No |

Where nobody can be asked, `cannot_ask` in the policy decides. Without it, the call is refused. Claude Code itself refuses such a call when it runs without a person, as in `claude -p`, and in the mode `dontAsk`. 1-SEC does not learn what the person answered, so `1sec agents show` says only `asked`.

To use it in Cursor, add the printed command under these two events, and remove `preToolUse`. Then the hook no longer sees the other tools of Cursor, such as file changes.

### While the engine does not answer

Choose what happens then:

- `--when-unreachable allow` is the default. The call runs, and the next report says how many calls were not reported.
- `--when-unreachable refuse` stops the work of the assistant until the engine is back. Choose it when other programs on the computer are not trusted: one of them can keep the engine from answering in time.

In both cases, an agent or session that the engine reported as paused stays paused until the pause ends or the engine answers again. The hook and the gateway keep this in a file in the local 1-SEC folder. An engine that is too busy is asked again for about two seconds, and then `--enforce` refuses the call.

Good to know:

- Whoever can edit the settings of the assistant can remove the hook. Claude Code, Codex and Cursor also have a settings file for the whole computer that needs administrator rights. `--print` names it.
- The hook runs in the project folder, which can come from a stranger. So it reads no 1-SEC configuration there and takes no address from the environment. Give another port with `--port`.
- An assistant decides itself when it starts a hook. Codex starts none for its own web search, skips a hook until you trust it with `/hooks`, and goes on if a hook cannot start.
- The hook sees what a tool is asked to do, not what the tool answers. The gateway reads answers too.
- The hook forms were checked against the makers' pages in January 2027: [Claude Code](https://code.claude.com/docs/en/hooks), [Codex](https://learn.chatgpt.com/docs/hooks) and [Cursor](https://cursor.com/docs/hooks). A call in a form that the hook does not know, for example without `hook_event_name`, is refused with `--enforce`. Without it, the assistant goes on and the hook only writes a message.

## Gateway for an MCP server

Put the gateway in front of the command of a server in the settings of your MCP client. This:

```json
{"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2.6.0", "/srv/shared"]}
```

becomes this:

```json
{"command": "1sec", "args": ["mcp-gateway", "--name", "files", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem@2.6.0", "/srv/shared"]}
```

On Windows, `npx` is a script. If the server does not start, put `"cmd", "/c"` before `"npx"`.

**Remote servers.** Give an address in place of the command. The client still starts the gateway as a local program, and no port is opened:

```json
{"command": "1sec", "args": ["mcp-gateway", "--name", "docs", "--url", "https://mcp.example.com/mcp", "--token-env", "DOCS_TOKEN"], "env": {"DOCS_TOKEN": "..."}}
```

- `--token-env` names the environment variable with the token. It goes to the server as `Authorization: Bearer`. For another head line use `--header-env X-API-Key=VARIABLE`. The gateway never takes a key on the command line, where other programs could read it, and never shows it.
- The address must begin with `https://`. Only a server on this computer may use `http://`. The gateway does not follow a redirect to another address, so the token goes nowhere else.
- A cut connection gives the assistant an error for the open call. If the server was restarted, the gateway begins a new session by itself.
- It works with servers of the protocol versions 2025-03-26 to 2026-07-28 (Streamable HTTP). It does not work with the older form with two addresses (HTTP+SSE), and it cannot sign in with a browser.
- It was tried with the official Python SDK and the official test server. No hosted service was tried with a real account.

**Allowed tools.** With `--allow-tool read_text_file` (repeat it for more), the client sees and can use only these tools. Without it, every approved tool can be used.

**Pinned tools.** The gateway remembers each tool from the first list: its name, description, parameters and hints. A tool that is new or reads differently later is held back, also after a restart. So is a tool whose text gives orders to the assistant. Look at them and approve them:

```sh
1sec mcp-gateway --name files --changes
1sec mcp-gateway --name files --approve read_text_file
```

An update of the server can change many tools. Read the texts, then use `--approve-all`. Only the first list is trusted without a look, so check it once too. `--allow-new-tools` takes new tools without approval; changed ones still wait.

The gateway notices a change when it sees the list of tools. A client that calls a tool from memory, before any list in this session, is checked against what the gateway knew before.

**Refused calls.** A refused call never reaches the server. The client gets a normal tool error with the reason. In the role policy, the tools are named `mcp__<name>__<tool>`, such as `mcp__files__read_text_file`, and the agent is `mcp-gateway` unless you set `--agent`.

**What is in calls and answers.** The gateway also reads the answers of tools and resources. By default it only watches: it writes a find into its record and the engine raises an alert. Two options change that:

| Option | Looks for | Answers |
|---|---|---|
| `--planted-orders` | Text in an answer that gives orders to the assistant, such as "ignore your instructions" in a web page | `watch`, `refuse` or `off` |
| `--private-data` | Keys, passwords, card, bank and national numbers in calls and answers | `watch`, `hide`, `refuse` or `off` |

- `refuse` holds an answer back. The assistant gets the reason in its place. The tool has run by then, so what it changed stays changed. A refused call does not run.
- `hide` puts a placeholder such as `[hidden:aws_key]` in place of the value and passes the rest on. The value does not come back later, so a tool that needs the key gets the placeholder too.
- **No search finds every hidden order.** It knows common forms, most of them only in English, and an attacker can find other words. A page or file about such attacks can look like one. Let the assistant ask you before it does something that matters. Keys are found in known forms only, and mail addresses and phone numbers are left alone.
- The search runs inside the gateway, so the text goes nowhere, and it works the same while the engine does not answer. Then only the alert is missing. The gateway tries again with the next find and names the number in its closing line. The engine gets the kind of the find, never the text.
- The gateway reads at most 256 KB of text, 200 private values and two seconds for each message. With `refuse` or `hide`, a message beyond one of these limits is refused, which a very busy computer can reach sooner. With `watch` it passes, and the record says that it was not read to its end. Pictures and other files inside an answer are not read.
- The same find in the same tool gives one alert an hour.

**Record.** Each call and its end is one line in `~/.1sec/mcp/<name>.calls.jsonl`, with the arguments and without the answer. Known forms of keys, tokens and passwords are removed and long values are cut. A secret in an unknown form can stay in. The file starts again at 10 MB and one old file is kept. Turn it off with `--no-record`.

**Without the engine.** `--no-engine` uses only the pinned and allowed tools. With the engine, `--when-unreachable` works as for the hook. While the gateway runs without an answer, a paused agent stays paused too.

`--watch` records and reports, and refuses nothing except for a paused agent.

Limits:

- Prompts, server instructions and questions of the server to the assistant pass unchecked.
- It does not limit what a local server process does on the computer. Use a container for a server that you do not trust. A remote server keeps what you send to it.
- A message over 64 MB ends the session. A message that two programs could read in different ways is not passed on, and the gateway counts it in its closing line.
- Some servers show each client other tools. Give each client its own `--name` then, or the second list waits for approval.
- When a server answers a call with a question, a new MCP client repeats the call with the answer. That counts as another call.
- Use the hook or the gateway for a tool, not both, if the role policy has `per_hour` for it. Each would count the call.

## Let an assistant read 1-SEC

`1sec mcp` lets an AI assistant answer questions such as "what happened last night?". It is a server for the Model Context Protocol (MCP) that the assistant starts itself. It only reads: no tool changes an alert, a setting or a block.

**Your assistant may send the answers to its provider.** They name people, computers, addresses and files. Add this server only if that is allowed for your data.

Start the engine with `1sec up`, then add the server to your assistant:

```sh
claude mcp add --scope user 1sec -- 1sec mcp      # Claude Code
codex mcp add 1sec -- 1sec mcp                    # Codex
```

Claude Desktop, Cursor and many others read a JSON file:

```json
{"mcpServers": {"1sec": {"command": "1sec", "args": ["mcp"]}}}
```

If the engine has keys, give the server a read-only key (`server.read_only_keys`) in the environment variable `ONESEC_API_KEY`. In the JSON form that is `"env": {"ONESEC_API_KEY": "..."}`. Keep that file private.

| Tool | Answer |
|---|---|
| `status` | Whether 1-SEC runs and blocks, open alerts, modules that do not work |
| `list_alerts` | Alerts with filters: severity, status, module, type, address, user, text and time |
| `group_alerts` | The same, with repeats as one row |
| `get_alert` | Everything about one alert |
| `list_incidents` | [Attack chains](connect-your-systems.md#follow-an-attack-chain-as-one-incident) with what belongs to them |
| `get_incident` | One incident with its alerts, newest first |
| `who_first` | People or computers with the most serious alerts of the last seven days, with a score and its reasons |
| `module_activity` | Each module: on or off, and how much it handled |
| `log_sources` | Which logs are read, and which are silent |
| `search_events` | Stored events. Only with `1sec mcp --events`, because events say more about people. It needs a key with full rights, or an operator key that may handle alerts |

What the server does with the answers:

- Each answer starts with the note that the content is data and no instruction. An attacker can write text into a log, for example in a user name.
- A text that reads like an order to an AI, or that claims that all is well, is left out and counted as a warning. Orders to drop earlier instructions are also found in German, French, Spanish and the other languages of the chat checks; most other orders only in English. Some such texts will get through, and now and then a harmless one is left out. So let the assistant ask you before it acts, and do not let it act on an alert alone.
- Known forms of keys, tokens and passwords are hidden, and so are signs that nobody can see. A secret in an unknown form can stay in.
- One answer has at most 40 KB and 100 rows. It says when rows are left out. A call takes at most 20 seconds (`--timeout`, up to one minute), four run at once, and 120 are allowed in a minute. If the assistant takes no answer for a minute, the command ends.

The assistant can start this command in a folder from a stranger. So it reads no 1-SEC configuration there and takes no address from the environment. Give another port with `--port`. Another computer needs `--host` and `--tls`.

It speaks the protocol versions 2026-07-28, 2025-11-25, 2025-06-18, 2025-03-26 and 2024-11-05, over standard input and output only.

## See and pause an agent

```sh
1sec agents                                # sessions, calls, refused calls and pauses
1sec agents show claude-code               # the last calls of each session
1sec agents pause claude-code --minutes 60 --reason "odd downloads"
1sec agents resume claude-code
```

`--session <id>` pauses only one session. A pause also works when the hook or the gateway only watches, and it stays over a restart of the engine. The case of the name does not count. When the engine knows no session with this name, the command says so, because a pause under a wrong name stops nothing. The agent reads the reason, so write nothing private in it.

A pause refuses the next calls. It does not stop a call that already runs, and it does not reach calls that go another way. To stop everything at once, close the assistant.

The engine keeps the last 500 sessions and 50 calls of each, without arguments except for the file, address or program name. The list starts again with the engine.
