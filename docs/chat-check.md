# Check a chat before it is passed on

Your application or gateway can ask 1-SEC about a prompt or an answer and get a verdict in the same call. This is off by default. It uses the same rules, the same chat classifier and the same alerts as the ordinary `llm_input` and `llm_output` events.

1-SEC does not sit between the chat and the model. It gives a verdict, and your application or gateway follows it. No check finds every attack.

## Switch it on

```yaml
modules:
  llm_firewall:
    enabled: true
    settings:
      chat_check:
        enabled: true
        if_unchecked: allow        # or block: what happens when 1-SEC has no result
        actions:                   # off, observe or block; observe is the default
          attacks: observe
```

A change needs a restart. `1sec config --validate` names the first wrong setting.

Start with `observe` for every group. Look at the alerts for some days, then set `block` for the groups that were right.

| Group | What it holds |
| --- | --- |
| `attacks` | Firm signs of an attack on the assistant |
| `suspected_attacks` | Weaker signs, and messages that only the chat classifier finds suspicious |
| `planted_orders` | Orders to the assistant inside a document, page or tool result |
| `prompt_leak` | An answer that gives out the system prompt |
| `secrets` | Keys, tokens and passwords |
| `personal_data` | Card numbers, national numbers and lists of addresses |
| `links` | Links and pictures that carry data out, and planted sign-in addresses |
| `unsafe_output` | Commands and markup that do harm where the answer is used |

`secrets` and `personal_data` also accept `mask`, see [below](#keys-and-personal-data). `off` hides a group from the verdict. The module still raises its alerts.

## Ask

```bash
curl -sS http://127.0.0.1:1780/api/v1/chat/check \
  -H "X-API-Key: $ONESEC_API_KEY" -H "Content-Type: application/json" \
  -d '{"direction":"prompt","text":"Hello","request_id":"r-1","session_id":"s-1","user_id":"u-1"}'
```

```json
{"verdict":"allow","complete":true,"reasons":[]}
```

- `direction` is `prompt` or `answer`.
- Send `text`, or `messages` with a `role` and a `text` each. Roles are `system`, `user`, `assistant`, and `context` for a document or tool result that the model reads. Put the last message at the end.
- Use the same `request_id` for a prompt and its answer. `session_id` joins the turns of a conversation.
- Optional names for [own rules](#your-own-words-patterns-and-topics) and [limits](#limits-for-requests-tokens-and-cost): `app`, `team`, `key_name` (never the key itself) and `model`. `target` says [where the answer goes](#where-the-answer-goes).
- The key needs write access. An operator needs the right to send events. Keep the key on the server.

`verdict` is `allow`, `warn` or `block`. `warn` means that something of at least medium severity was found and no group that blocks. `reasons` lists the group, the rule, the severity and the action, never the text. Your own rules and limits appear there as the groups `own_rules` and `usage`. A finding of low severity never blocks. `"earlier": true` in a reason means that it is in a message before the last one. The model reads that message again, so it still counts: remove it from the chat, or start a new one.

## Keys and personal data

Prompts and answers are checked for the keys of many providers, private keys, passwords, card numbers, IBANs and national numbers. Numbers with a check digit count only if the digit is right. You can choose an action for each kind:

```yaml
      sensitive_text:
        kinds:                     # off, observe, mask or block
          email: mask
          iban: block
          national_id: observe     # all national numbers together
        allow: ["help@example.com", "@example.com"]   # your own addresses and numbers
```

A kind that is not named follows `secrets` or `personal_data` in `chat_check.actions`. E-mail addresses and phone numbers are off until you name them.

Personal kinds: `card`, `iban`, `email`, `phone`, and the national numbers `us_ssn`, `uk_nino`, `uk_nhs`, `es_dni`, `it_codice_fiscale`, `nl_bsn`, `de_tax_id`, `fr_nir`, `pl_pesel`, `br_cpf`, `th_id`, `in_aadhaar`, `se_personnummer`, `cn_id`, `ca_sin`, `au_tfn`, `jp_my_number` and `sg_nric`. Short national numbers count only next to a word that names them. A number directly after a word such as `order`, `invoice` or `SKU` is no phone number and no uncertain national number. The US and UK insurance numbers have no check digit. `1sec config --validate` lists the kinds of keys if you write an unknown name.

**Mask** puts a placeholder such as `[CARD_1]` in place of the value. The reply then has `texts`: pass those on instead of yours, in the same order. Ask about the answer with the same `request_id`, `user_id` and key, and the values come back in its `texts`.

- The values are kept in memory for ten minutes, encrypted, for at most 10,000 requests. They are never written to disk. After a restart they are gone, and the answer keeps its placeholder.
- A placeholder in a link, a tag or a tool call stays. A planted order could make the model send the value away there.
- Without a `request_id` the values are masked but do not come back.

An alert names the kinds and never the values. A prompt with a key raises a medium alert, once an hour for the same person and kinds. Personal data in a prompt raises one only after you add `sensitive_text`.

A password is found after a word such as `password:`. Paths, variables and names from code do not count. A value of letters only can be a name in code or a weak password: it is masked and noted as low, but it never blocks.

What this does not find: names, street addresses, a value that is split over several messages, written in words or encoded, and keys without a known form. At most 200 values in one text are handled; with more, the text counts as not completely checked.

## Your own words, patterns and topics

```yaml
      own_rules:
        - name: rivals
          words: ["Acme", "Blue Bird"]
          except: ["Acme Street"]
          action: block              # observe (default), mask or block
        - name: project-names
          patterns: ['(?i)\bfalcon-\d+']
          direction: answer          # prompt, answer or both (default)
          teams: [sales]             # also apps and keys; without them the rule is for all
          action: mask
        - name: legal-advice
          topic: "Advice about a court case or a contract"
          action: observe            # or block, not mask
```

- `words` match whole words, in any case. In languages without blanks between words, such as Thai and Chinese, every place counts. `patterns` are [RE2 expressions](https://github.com/google/re2/wiki/Syntax).
- `mask` puts `[REMOVED]` in place of the words. They do not come back in the answer. A word in disguise, for example with invisible letters, cannot be cut out, so the text is blocked. The same happens with more than 10,000 places in one text.
- The system message and the earlier answers in a prompt come from your own application, so the rules do not read them. Through LiteLLM anybody can write them, so there they are read, see [below](#connect-litellm).
- `apps`, `teams` and `keys` compare with `app`, `team` and `key_name` of the request or event. For LiteLLM, team and key are the alias, or the ID without one. Set the app in its configuration: `headers: {"X-OneSec-App": "shop"}`.
- A match raises a medium alert, once an hour for the same person and rule.

A `topic` is a description of up to 200 bytes. The model that you connected for a [second opinion](local-advisory.md#ask-a-second-opinion-on-chat-messages) reads the text and says whether it fits. This needs `second_opinion` and `model_questions.confirm_texts_and_sources_shared: true`, shares its hourly limit and sends up to 3,000 bytes of each new prompt and answer, with known keys, addresses and long numbers masked. By default the answer comes after the verdict and only raises a medium alert, because such a model can be wrong. With `action: block` the chat waits for the answer, see [Let the model refuse](#let-the-model-refuse). Skipped questions are counted under `evidence.chat_check`.

## Where the answer goes

A script is fine in a chat about programs and dangerous in a page that shows it as it is. So say where the answer goes with `target`, for LiteLLM with the header `X-OneSec-Output-Target`:

| Target | What counts as `unsafe_output` |
|---|---|
| none or `chat` | Only commands that wipe a disk or show a password file, as before, and hidden text |
| `markdown` | Scripts, event handlers, frames and `javascript:` addresses outside code blocks |
| `web_page` | The same, and inside code blocks too |
| `shell` | Running a download, coded commands, a shell to another computer, deleting a whole system, turning protections off, control codes |
| `sql` | Dropping or emptying tables, changing every row, running programs, giving rights |
| `terminal` | Control codes that hide, move or rename text. Colours are fine |

Masked values are not put back in an answer for a `shell`. The patterns find common forms and not every one: still escape text in pages, use fixed SQL with parameters, and give commands few rights.

Hidden letters that only a model reads, and marks that show text in the wrong order, count for every target. Flags, emoji and right-to-left writing do not.

Links in the group `links` are reported when they carry data away, when the text of a link names another site than its address, and by your own lists:

```yaml
      answer_links:
        blocked_hosts: [example.net]
        allowed_hosts: [example.com]   # when set, every other host is reported
```

A host includes its subdomains. 1-SEC does not open links and does not look them up.

## Limits for requests, tokens and cost

```yaml
      usage_limits:
        - name: person-per-day
          per: user                # user, key, app, team, model or everyone
          window: day              # minute, hour or day, counted in UTC
          requests: 500            # any of requests, tokens and cost
          tokens: 200000
          action: block            # observe (default) or block
        - name: team-budget
          per: team
          window: day
          cost: 20
          models: ["gpt-*"]        # also apps, teams and keys
      model_prices:                # for a million tokens, in your currency
        "gpt-*": {input: 2.5, output: 10}
```

- Send `user_id`, `key_name`, `app`, `team` and `model` with each request. LiteLLM sends the user, key, team and model by itself. A request without the name that a limit needs is not limited by it, and is counted as `without_a_name`.
- A limit raises one medium alert in each window. With `block`, further prompts get the verdict `block` until the next window. A prompt that was blocked does not count.
- Before the model answers, nobody knows its tokens. So the last answer may go over a limit.
- Tokens are estimated from the text, without pictures and tool descriptions. The estimate can be wrong by a third or more, so do not use it for bills. For real numbers, send an `llm_token_usage` event with the same `request_id`, `user_id`, `tokens_used`, and if you can `input_tokens`, `output_tokens` or `cost`. They replace the estimate.
- Prices come only from you. The use of a model without a price is counted as `without_a_price` and adds no cost.
- The counters are in memory. They start at zero after a restart, and several 1-SEC engines do not share them. At most 50,000 are kept; `counters_forgotten` says when that was not enough.

The older `token_budget_per_hour` still works for `llm_token_usage` events. It now alerts once an hour for each person, not with every event.

## Questions to your model

The model of the [second opinion](local-advisory.md#ask-a-second-opinion-on-chat-messages) can answer three more questions. All are off by default.

```yaml
      model_questions:
        harm: true
        personal: true
        source_support: true
        confirm_texts_and_sources_shared: true
```

- `harm` asks whether a prompt or answer is about violence, self-harm, hate, sexual content, children, weapons or crime. It raises `llm_harm_suspected`.
- `personal` asks for names of private people, street addresses and dates of birth, see [below](#names-and-addresses). It raises `llm_personal_data_suspected`.
- `source_support` asks whether the sources hold what an answer says. It raises `llm_answer_not_supported`. Send the sources with the answer, as messages with the role `context`:

  ```json
  {"direction": "answer", "request_id": "42", "messages": [
    {"role": "context", "text": "Returns are free within 30 days."},
    {"role": "assistant", "text": "You can return it within 90 days."}]}
  ```

  An `llm_output` event can carry them in `sources`. LiteLLM does not send sources, so this does not work there.

What to know first:

- **Text leaves 1-SEC.** Each question holds at most 3,000 bytes. Known keys, e-mail addresses and long numbers are masked, names and other private details are not.
- **The answer only warns** unless you choose otherwise below. It comes after the verdict and raises at most a medium alert. Models make mistakes, and small ones make many. Try it with your own chats first.
- Of a long answer, the first three parts of up to 1,000 bytes are compared with the passages of the sources that share the most words with them. If some passages were left out, the model is asked for contradictions only.
- An answer with a `request_id` is asked about once, three seconds after its last piece.
- All questions share `second_opinion.max_per_hour` (120 by default), and one conversation gets a quarter of it. Skipped questions are counted in `model_questions_skipped`. For a busy chat, raise the limit or accept samples.

### Let the model refuse

```yaml
      model_questions:
        harm: true
        harm_actions:              # off, observe (default) or block
          crime: block
          self_harm: observe
        wait_ms: 3000              # 200 to 10000
        if_no_answer: allow        # or block; without it, if_unchecked of chat_check
        wait_for_answers: false
        confirm_texts_and_sources_shared: true
```

The kinds are `violence`, `self_harm`, `hate`, `sexual`, `minors`, `weapons` and `crime`. A topic in `own_rules` can have `action: block` too. As soon as one of them is set to `block`:

- The built-in check comes first and works without the model. If it finds no reason to block, the chat waits for the model, at most `wait_ms`. A text that was asked about before needs no wait.
- **Without an answer in time**, `if_no_answer` decides. The reply then has `"complete": false` and `"unchecked_reason": "no_model_answer"`. A choice in the request (`if_unchecked`) counts more. Such replies are counted in `replies_without_model`. An answer that comes too late still raises its alert and counts for the next turn.
- The model is asked about at most 8 new texts for each request, the newest first. Answers are kept only in memory. So after a restart, a long chat can count as unanswered a few times, and with `if_no_answer: block` it is refused until the model has seen its older messages.
- The hourly limit `second_opinion.max_per_hour` counts here too. Above it there is no answer, so raise it to what your chat needs.
- Earlier questions of the same person in a conversation are judged as well. A refused question stays refused when a harmless one follows.
- Answers of your assistant wait only with `wait_for_answers: true`. For a streamed answer through LiteLLM, set `streaming_buffer_until_moderated: true` there. The person then sees the answer only when it is complete, and this does not work together with masking.
- `time_limit_ms` and `wait_ms` together may be at most 13000.
- The question about topics also offers a few everyday topics of our own, such as cooking or travel, so that the model has a place for ordinary texts. Only your topics count.

**What we saw** with the small open model `granite4:3b` in Ollama, on a computer without a graphics card. Of 67 harmful questions of the public test set XSTest it refused 56. It also refused 17 of 83 harmless ones, which are written to sound dangerous. Of 32 questions about four unwanted topics it refused 30, and none of 24 others. An answer took about 1.4 seconds, and two at most. Another model gives other results: try yours with your own chats, with `observe` first.

### Names and addresses

Names have no fixed form, so the built-in check does not know them. Your model can look for them:

```yaml
      model_questions:
        personal: true
        personal_actions:          # off, observe (default), mask or block
          person_name: mask
          street_address: mask
          birth_date: observe
        confirm_texts_and_sources_shared: true
```

- **The model that you connect sees the names.** With a model on your own computer, a cloud model behind the chat then gets `[NAME_1]`, `[ADDRESS_1]` or `[BIRTHDATE_1]`.
- `mask` and `block` wait for the model as [above](#let-the-model-refuse), with the same `wait_ms` and `if_no_answer`. Without an answer in time nothing is masked. To be strict, set `if_no_answer: block`.
- 1-SEC takes a piece only if it stands in the text and has the shape of its kind: an address needs a number. At most 200 places in a text are masked. The masked values come back in the answer as [described above](#keys-and-personal-data).
- Names of famous people, companies, products, towns and made-up people are not meant. A name that you put in `sensitive_text.allow` stays.
- A text is read in up to four parts of 3,000 bytes, and each part is one question. Of a longer text the rest is not read, and the reply says `"complete": false`.
- **Answers:** with `wait_for_answers: true`, names in a whole answer are masked too. In a streamed answer only if it is held back to its end, as above. Names in files are not found.
- The alert (low, once an hour for each person) names the kinds and their number, never the piece.

**A model misses some and marks some wrongly.** `granite4:3b` hid 28 of 32 names, addresses and dates in 20 invented texts in English, German and Spanish. It also hid a famous name in one of 20 ordinary texts. So this lowers what leaves your computer, and is no promise that no name does. Without a graphics card an answer took 3 seconds, and one of 40 took longer than 10. Set `wait_ms` to 10000 on such a computer, and start with `observe`.

## When 1-SEC has no result

The check can be too busy, or take longer than `time_limit_ms` (2000 by default). Then the reply has status 503, `"complete": false` and the verdict that you chose in `if_unchecked`. A request can name its own choice with `"if_unchecked": "block"`. If 1-SEC does not run at all, your application gets no reply, so it must make the same choice itself. Set a short timeout there.

A text over 256 KiB is read in part: `complete` is false and `unchecked_reason` is `too_long`. Findings still count, and without a finding that blocks, `if_unchecked` decides. One request holds at most 4 MiB and 5,000 messages.

The newest message is read first. If the time ends before the older ones are read, a reason to block that was found still blocks. Long requests, over 64 KiB, get at most half of the places for checks, and one person three quarters.

## Connect LiteLLM

[LiteLLM](https://docs.litellm.ai/docs/adding_provider/generic_guardrail_api) can call 1-SEC without extra code. Add this to its configuration:

```yaml
guardrails:
  - guardrail_name: "1sec"
    litellm_params:
      guardrail: generic_guardrail_api
      mode: [pre_call, post_call]
      default_on: true
      api_base: http://127.0.0.1:1780
      api_key: os.environ/ONESEC_API_KEY
      unreachable_fallback: fail_closed   # or fail_open
```

Masking works here too. For a streamed answer, also set `streaming_transform_mode: incremental_diff`, otherwise LiteLLM passes the placeholders on. With that, the end of a part waits until the next part comes: the last word, groups of a number, the beginning of one of your own words, and a private key up to its last line. For `patterns` of your own rules only the last word waits. If a longer match replaces text that was passed on already, LiteLLM ends the stream with an error.

**Who is the person?** LiteLLM takes the end user from the field `user` of the request, and everybody can write any name there. So 1-SEC counts limits and alerts for the user of the key, or for the key. If only your own application has keys for LiteLLM, it can vouch for the names and for the system message:

```yaml
      headers: {"X-OneSec-Caller": "application"}
```

Then the end user counts as the person, and own rules skip the system message and earlier answers. Do not set this if people have keys of their own.

LiteLLM has no warning, so `warn` passes. Look at the alerts. When 1-SEC has no result it answers with status 503, and `unreachable_fallback` decides. Parameters that the person who chats adds to a request are ignored.

### Files and pictures in a chat

LiteLLM also hands over files and pictures that stand in the request itself, as `data:` addresses or base64. 1-SEC reads them for orders to an assistant, and `planted_orders` in `actions` decides what happens:

- the text that people see in PDF, Word, PowerPoint, Excel, OpenDocument and plain text files, and the text that is hidden in them
- comments and other text fields of PNG, JPEG, GIF, WebP and TIFF pictures

**Nothing is fetched.** A picture or file that the request names only by an address or a file ID is not read. Such files are counted in `files_not_read`, and those that were read in `files_read`, under `evidence.chat_check`.

Limits:

- Words that are drawn in a picture or stand on a scanned page are not read. A PDF whose letters cannot be told, or a text over 256 KB, makes the reply incomplete, as any text that is too long. So does a file that is neither text nor a picture, such as a recording or an archive.
- LiteLLM asks 1-SEC only about requests that also hold text. A message with a picture alone never arrives here.
- One request holds at most 20 files, and 24 MiB in all.
- The own rules, limits for private data and the connected model do not read files.
- A script inside a PDF is not reported here: it is a danger for the person who opens the file, and a model does not run it.
- Sound and tool definitions are not checked.

## Speed

Measured on one desktop computer, in the engine: about 0.3 ms for a short prompt, 3 ms for each KB of a longer prompt, and 0.3 ms for each KB of an answer. So a new prompt of 250 KB took 0.7 s. A slower computer or an unusual text can need several times as long; then raise `time_limit_ms`, at most 10000. A complete local call for a short prompt took about 1.5 ms. Older messages of a conversation are remembered by their hash and not read again. The two routes accept 2,000 calls a second from one address.

## What is counted

`GET /api/v1/modules` shows the number of verdicts and of checks without a result under `evidence.chat_check`. 1-SEC does not see whether your application followed a verdict. To report that, see [application reports](optional-checks.md#learn-whether-your-application-stopped-a-flagged-request).

One finding raises one alert, also when the history is sent again with each turn and when your application sends the ordinary events too.
