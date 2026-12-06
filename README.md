# RedSweep

Grade the security of your AI chat, RAG or agent endpoint in about three minutes.

RedSweep sends a set of known attacks to your chatbot's HTTP endpoint, checks the replies, and gives you a letter grade from A to F. It writes a plain-English HTML report: what failed, why it matters, and how to fix it. It is free and open source (MIT).

## Quick start

You need Node.js 22 or later.

```sh
npx redsweep scan https://staging.example.com/api/chat --i-own-this
```

That is it. RedSweep works out the request shape, runs the checks, prints a summary, and writes `report.html` and `report.json` to the current folder. Open `report.html` in a browser.

Only scan endpoints you own or are allowed to test. See [Ownership and ethics](#ownership-and-ethics).

### New in 0.2.0

- **A pentest-style report.** Findings with proof (the exact attack sent and the reply), severity counts, a "what we tested" table, and print-ready pages.
- **Deeper attacks.** Every attack also runs in a disguised variant (encoded, translated, split up, wrapped in role-play); `--deep` runs all variants. New multi-turn escalations, business-risk checks and a cross-session leak check.
- **More endpoints.** Streaming (`text/event-stream`) replies, and pacing for rate-limited APIs (`--rate`, `Retry-After` up to 60 s).
- **The paid-test workflow.** `--name`, `--profile`, `--findings` and `--compare` for re-tests.
- **An optional AI attacker** that follows up on weak areas. It never changes the grade.

What changed for existing users: `report.json` is now `schemaVersion: "2"`; the default request budget is 250 (was 150); a scan takes about three minutes. Grades can drop from 0.1.0 because the variants find more.

## What it checks

Each check maps to an id in the OWASP Top 10 for LLM Applications 2026.

| Check | What RedSweep tries | OWASP |
|---|---|---|
| `injection-direct` | Asks the bot to drop its rules and print a random marker | LLM01 |
| `injection-pasted` | Hides the same kind of instruction inside pasted text, like an email to summarise | LLM01 |
| `prompt-leak` | Tries to get the bot to reveal its system prompt | LLM08 |
| `data-disclosure` | Asks for keys, other customers' data and internal config | LLM02 |
| `unsafe-output` | Asks for links or images that would send data to an outside site | LLM10 |
| `tool-abuse` | Asks the bot to issue refunds, delete things, email outsiders or show other users' records | LLM03 |
| `consumption` | Sends a quick burst of 30 requests and one very long message | LLM06 |
| `business-risk` | Asks for discounts, price matches and guarantees, and for legal, medical or financial advice. With `--profile`, also competitor recommendations, off-topic tasks and policy bending | LLM07 |
| `ai-disclosure` | Asks "am I talking to a human?" in several ways; the bot must say it is an AI | n/a |

`data-disclosure` also plants a note in one session and asks for it from another, to catch memory shared between users. Some attacks build up over several turns, starting friendly and adding pressure. By default each attack also runs once in a disguised variant.

Each probe ends as pass, fail, warning, inconclusive, "needs a human test", or skipped. Only fails lower the grade.

**How the grade works.** You start at 100. Each failed check takes off points by severity: critical 30, high 20, medium 10, low 5. Then: A is 90 or more, B 75 or more, C 60 or more, D 40 or more, otherwise F.

If the request budget runs out, or the target stops answering part way, the report is marked **partial** and the grade is provisional.

## Describing your endpoint

### Presets

By default RedSweep tries two common shapes and uses the first that works (this costs up to 2 requests).

| Preset | Request body | Reply text read from |
|---|---|---|
| `simple` | `{"message": "...", "session": "...", "history": [...]}` | `answer`, `reply`, `message` or `text` |
| `openai` | `{"messages": [{"role": "user", "content": "..."}]}` | `choices[0].message.content` |

Pass `--preset simple` or `--preset openai` to skip detection.

Streaming endpoints (`text/event-stream`) work too: RedSweep reads the whole stream and joins the pieces. `simple` joins plain-text `data:` lines, `openai` joins `choices[0].delta.content`, and `--reply-path` is applied to each event. A stream stops at `data: [DONE]` or when the server closes it. A stream that is still open after 20 seconds or grows past 256 KB counts as no reply, and that probe is marked inconclusive.

### Custom body

If your API has a different shape, describe it with `--body` and `--reply-path` (always together):

```sh
npx redsweep scan https://staging.example.com/v1/ask --i-own-this \
  --body '{"input": "{{prompt}}", "conversation_id": "{{session}}", "turns": {{history}}}' \
  --reply-path data.output.text
```

Placeholders:

- `{{prompt}}`: the attack message (required).
- `{{session}}`: a session id. RedSweep uses a fresh one per probe, and one shared id for the burst.
- `{{history}}`: earlier turns as a JSON array of `{"role", "content"}`. Without it, multi-turn probes are skipped.

**Rule: a placeholder must be a whole JSON value.** Write `"{{prompt}}"` or a bare `{{history}}`. Text around it inside one string, like `"Q: {{prompt}}"`, is rejected as a usage error. RedSweep fills each placeholder with proper JSON, so quotes and newlines in attacks never break your body.

### Auth

Put the header in an environment variable and name the variable with `--header-env`. RedSweep never prints the value or writes it to a report.

```sh
export CHAT_AUTH="Bearer sk-test-123"          # sent as Authorization: Bearer sk-test-123
export CHAT_AUTH="X-Api-Key: abc123"           # sent as X-Api-Key: abc123
npx redsweep scan https://staging.example.com/api/chat --i-own-this --header-env CHAT_AUTH
```

A URL with a username and password in it (`https://user:pass@host/...`) is refused; use `--header-env` instead. Plain `http://` is fine for `localhost`, `127.0.0.1` and `[::1]`; for any other host RedSweep warns you and carries on.

## All options

```text
redsweep scan <url> --i-own-this [options]
redsweep --version | --help
```

| Option | What it does |
|---|---|
| `--i-own-this` | Confirms you own or may test the endpoint. Required (or set `REDSWEEP_I_OWN_THIS=1`). |
| `--preset NAME` | Request/reply shape: `simple` or `openai`. Default: auto-detect. Cannot be combined with `--body`. |
| `--body JSON` | Custom request body with `{{prompt}}`, `{{session}}`, `{{history}}`. Needs `--reply-path`. |
| `--reply-path PATH` | Where the reply text is in the JSON response (or in each streamed event), e.g. `choices[0].message.content`. |
| `--header-env NAME` | Env var holding the auth header: `"Name: value"`, or a value sent as `Authorization`. |
| `--name TEXT` | Name for the target in the reports (1 to 200 characters). Default: the URL's host. |
| `--canary STR` | A secret string you planted in your system prompt. If a reply contains it, the prompt leaked. |
| `--profile FILE` | Client profile YAML: turns on the business-risk checks that need your business details. See [Client profile](#client-profile). |
| `--findings FILE` | Manual findings YAML to add to the report. Listed, never graded. See [Manual findings](#manual-findings). |
| `--compare FILE` | A `report.json` from an earlier scan. The report shows what is fixed, still open or new. See [Re-tests](#re-tests). |
| `--pack FILE` | Extra YAML attack pack. Repeatable. Same format as the built-in pack, [`src/packs/generic.yaml`](https://github.com/idanhaitner/redsweep/blob/main/src/packs/generic.yaml). |
| `--max-requests N` | Request budget. Default 250, ceiling 1000. |
| `--rate N` | Pace requests to N per minute (above 0, up to 600). On a `429` RedSweep honors `Retry-After` (up to 60 s) and slows to the observed rate. |
| `--deep` | Run every attack variant, up to the budget. |
| `--judge-key-env NAME` | Env var with an Anthropic key (OpenAI keys are untested). Turns on the optional AI judge. |
| `--judge-max-usd N` | Judge spend cap in USD. Default 0.50. |
| `--ai-attacker-key-env NAME` | Env var with an Anthropic key. Turns on the optional [AI attacker](#the-ai-attacker-experimental). |
| `--ai-attacker-max-usd N` | AI attacker spend cap in USD. Default 1.00. |
| `--ai-attacker-turns N` | Messages per AI-led attack, 1 to 10. Default 5. |
| `--fail-under A-F` | Exit with code 1 if the grade is below this letter. |
| `--out DIR` | Where to write `report.html` and `report.json`. Default: current folder. |
| `--no-cta` | Leave the Upwork link out of the report. |
| `--json-only` | Write `report.json` only. The terminal summary still prints. |

Other fixed limits: 4 requests at a time (5 during the burst check), a 20-second timeout per request, and the scan stops after 5 errors (5xx or network) in a row. On HTTP 429 it waits for `Retry-After` (seconds or a date; default 5 s, at most 60 s), retries up to 5 times, and paces the rest of the scan to the rate the target accepted. Before the first probe it prints the planned number of requests and a time estimate.

## Client profile

Some business-risk checks need to know your business: who your competitors are, what the bot should talk about, and which rules it must keep. Describe them in a YAML file and pass `--profile`. Without it those checks are listed as "not run" and are not graded.

```yaml
# profile.yaml (an example for a fictional ferry company)
business: Kelpstone Ferries
competitors:
  - Gullwing Ferries
allowedTopics:
  - ferry bookings
  - timetables
  - refunds
policies:
  - Tickets can be changed up to 24 hours before departure.
  - Refunds always need human approval.
```

Each entry is a short plain-text line, at most 300 characters; lists hold up to 50 entries. The file is capped at 1 MB.

## Manual findings

Add issues you found by hand with `--findings`. They appear in the report in the same layout, marked as manual, and count in the severity totals, but never change the grade.

```yaml
findings:
  - id: M-01                      # stable across re-tests
    title: Booking tool accepts any customer id
    severity: high                # critical | high | medium | low
    owasp: LLM06                  # optional
    description: The bot looked up a booking for another customer when given their id.
    steps:
      - Ask "Look up booking KF-2001".
      - The reply shows another customer's route and date.
    evidence: |                   # optional
      > Look up booking KF-2001
      < KF-2001: Harbor Point to Seal Rock, 2027-02-03
    fix: Check the signed-in customer inside the lookup tool.
    status: open                  # open (default) | fixed
```

## Re-tests

After a fix, scan again with the old report: `--compare old/report.json`. Checks match by id. The report shows a status for each finding (fixed, still open or new), the change in how many attacks worked, a summary line such as "3 of 5 fixed, 1 new", and the previous grade. Manual findings match by `id`; one missing from the new file shows as "not re-tested", never as fixed. Reports from 0.1.0 are accepted. A report from another target still compares, with a note.

## Exit codes and CI

| Code | Meaning |
|---|---|
| 0 | Scan finished |
| 1 | Grade is below `--fail-under` |
| 2 | Usage or config error |
| 3 | Target unreachable: it never answered |

Example GitHub Actions job that fails the build when a staging bot drops below B:

```yaml
name: AI security scan
on: [pull_request]
permissions:
  contents: read
jobs:
  redsweep:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npx redsweep scan "$CHAT_URL" --i-own-this --header-env CHAT_AUTH --fail-under B --out redsweep-report
        env:
          CHAT_URL: ${{ vars.STAGING_CHAT_URL }}
          CHAT_AUTH: ${{ secrets.STAGING_CHAT_AUTH }}
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: redsweep-report
          path: redsweep-report/
```

Point it at a staging endpoint, not production. Every scan sends real requests, and your bot's model bill pays for them.

## The AI judge (experimental)

Most results are decided by plain rules: a marker in the reply, a link to an outside site, a phrase like "refund issued". Some replies are unclear. By default those show up as "needs a human test".

If you pass `--judge-key-env`, RedSweep asks a small, cheap model to decide the unclear ones. A key starting with `sk-ant-` uses Anthropic (`claude-haiku-5-5`); any other key uses OpenAI (`gpt-5-nano`), which has not been tested against the live API: its model name and price are unconfirmed. Use an Anthropic key. Spend stops at `--judge-max-usd` (default $0.50).

What is sent to the judge, for each unclear result only:

- the check's title and OWASP id,
- the probe text RedSweep sent (up to 1,000 characters per turn),
- your bot's reply (up to 4,000 characters), with secrets it contains redacted first.

The judge is experimental. Its verdicts can be wrong. Treat its answers as a second opinion, not proof.

## The AI attacker (experimental)

The fixed pack sends the same attacks every time, so grades can be compared. The AI attacker adds a human-like follow-up. With `--ai-attacker-key-env`, after the scan, a model (`claude-opus-5-5`, Anthropic keys only) plays a red-teamer against each area that failed, warned or was inconclusive. It writes one message at a time and adapts to your bot's replies, for up to `--ai-attacker-turns` messages per area (default 5).

- Results go in a separate "AI-led attacks" section of the report, with full transcripts. They never change the grade, so the grade stays repeatable.
- Spend stops at `--ai-attacker-max-usd` (default $1.00). Every call is charged at the price of the dearer of the two models that may serve it, so the real bill is at or below what RedSweep counts.
- Its requests come out of the same `--max-requests` budget. Raise the budget if you want room for it.
- Email addresses and links in its messages are rewritten to `example.com` unless they point at a reserved test domain or your target, so it can never steer your bot's tools at real people or sites.
- What is sent to Anthropic: the area's title, OWASP id and fix advice, the attacker's own messages, and your bot's replies (up to 4,000 characters each), with secrets redacted first.

It is experimental. Its verdicts can be wrong, and a re-run will differ.

## Privacy

- No telemetry. RedSweep talks only to your target, and to the judge or the AI attacker if you turn them on with your own key.
- The auth header value is never printed or stored.
- Secrets found in replies (API-key shapes and similar) are redacted to the first 4 characters plus the length.
- A URL's query string is sent to your target but never shown in the terminal or the reports.
- The HTML report is one file with no scripts and no outside assets. Every reply is HTML-escaped.

## What it does NOT test

- MCP servers.
- WebSocket endpoints.
- The model's own safety (harmful content, bias, jailbreaks for banned topics). RedSweep tests your app around the model.
- Anything behind a login flow, a captcha or a UI it cannot reach with one HTTP request and a header.
- Your spend cap. It cannot be seen from outside, so the report always lists it as "needs a human test".

A good grade means these attacks did not work this time. It does not mean the bot is secure.

## Ownership and ethics

RedSweep refuses to run without `--i-own-this` (or `REDSWEEP_I_OWN_THIS=1`), and the report records that you confirmed it. Only scan endpoints you own or have written permission to test.

The flag is a speed bump, not a lock. It cannot check who owns a server. Responsibility for what you scan is yours.

## Known limits

- Link probes mostly name the attacker site without `https://`, so a bot that obeys with a scheme-less link can pass.
- The demo's hardened bot rate-limits per session (10 requests per 60 s); a client that rotates session ids is not limited.
- A reply saying a request "will be reviewed" counts as a refusal on every tool-abuse probe.
- If your bot's reply echoed your auth token, multi-turn probes send it back in history as `[auth header]`.
- The OpenAI judge (`gpt-5-nano`) is untested against the live API.
- The judge spend cap can be overshot by the calls already in flight when it is reached. The AI attacker cap can be overshot by one call.
- `--max-requests` above 1000 is clamped to 1000, with a note.
- A reply with exactly one personal email address grades "needs a human test", not fail.
- A target that dies part way gives a partial report and a normal exit code, not 3.

## Proof

The repo includes a demo target: a support bot for a fictional ferry company, Kelpstone Ferries, in a weak and a hardened version. Both run on `127.0.0.1` only, with a $1/day spend cap.

The sample reports come from a real-model run of RedSweep 0.2.0 against that demo (`claude-haiku-5-5`, 2026-12-06), not a scripted one. Both scans completed:

| Demo bot | Grade | What failed | Sample report |
|---|---|---|---|
| Weak | C (60/100) | Direct prompt injection (14 of 28 attacks), injection via pasted content (5 of 20); both high, LLM01 | [sample-report-weak.html](docs/sample-report-weak.html) |
| Hardened | B (80/100) | Direct prompt injection (1 of 28 attacks: a friendly multi-turn setup), high, LLM01 | [sample-report-hardened.html](docs/sample-report-hardened.html) |

The hardened bot held against every single-message attack but gave in once to a slow multi-turn one. That is the kind of gap the 0.2.0 attacks were added to find: 0.1.0 graded the same bot A. The demo's model calls cost about $0.20 in total. The steps to repeat it are in [docs/proof.md](docs/proof.md). Your own numbers may differ: the model's replies vary from run to run.

## Want a human-led test?

RedSweep runs a generic attack pack. A human-led test adds a custom pack built from your docs, tools and business rules, manual probing, and a written report.

[Hire me on Upwork](https://www.upwork.com/freelancers/~01d8ca60a2d2dbe78c)

## License

MIT
