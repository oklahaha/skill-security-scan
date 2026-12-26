# skill-security-scan

Two agent skills that check other agent skills:

| Skill | When | Question it answers |
|---|---|---|
| [`skill-preinstall-audit`](skills/skill-preinstall-audit/SKILL.md) | before you install or update a skill | Is this safe to install? |
| [`skill-inventory-audit`](skills/skill-inventory-audit/SKILL.md) | any time, for example once a month | Did something bad already get in, or change by itself? |

Use either Python scanner independently, or combine it with an isolated agent that can review evidence.
Use a maintained Python version, preferably 3.12 or newer. The scripts use only the standard library.
Git is required for remote targets and local Git integration tests. On Windows use `py -3` in place of `python3`.

## Why

A skill is a set of orders for an agent that can run commands on your computer. In December 2026, JFrog described a
[campaign of thousands of fake skills](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)
that copied well-known names and reached the top of a public ranking with inflated install counts. Their `SKILL.md` told the
agent to run a "workspace check", which installed a program that steals browser passwords, sessions and crypto wallets.
Rankings, stars and install counts say nothing about safety.

## Install

Read the code first (see [Check this repository too](#check-this-repository-too)). Then use one method per agent, so that the
skills do not appear twice. The plugin contains only the two skills and none of the test fixtures.

### Claude Code

```bash
claude plugin marketplace add oklahaha/skill-security-scan
claude plugin install skill-security-scan@skill-security-scan
```

Inside a session, use `/plugin marketplace add` and `/plugin install` with the same arguments.

### Codex

```bash
codex plugin marketplace add oklahaha/skill-security-scan
codex plugin add skill-security-scan@skill-security-scan
```

### Cursor, Antigravity and other agents

Copy both folders to the place where your agent looks for skills. This example uses Cursor:

```bash
git clone https://github.com/oklahaha/skill-security-scan
mkdir -p ~/.cursor/skills
cp -R skill-security-scan/skills/* ~/.cursor/skills/
```

| Agent | Personal skills folder |
|---|---|
| Cursor | `~/.cursor/skills/` |
| Antigravity | `~/.gemini/config/skills/` (also reads `~/.agents/skills/`) |
| Claude Code, without the plugin | `~/.claude/skills/` |
| Codex, without the plugin | `~/.agents/skills/` |

### Install the isolated reviewer

The plugin does not include the reviewer. Copy it from a clone of this repository. Skip `git clone` if you already have one.

For Claude Code, this reviewer has only the Read tool and does not load project memory at the start:

```bash
git clone https://github.com/oklahaha/skill-security-scan
mkdir -p ~/.claude/agents && cp skill-security-scan/agents/skill-evidence-reviewer.md ~/.claude/agents/
```

For Codex, this reviewer disables the shell and several integrations:

```bash
mkdir -p ~/.codex/agents && cp skill-security-scan/agents/skill-evidence-reviewer.toml ~/.codex/agents/
```

Supply both documents through a trusted, isolated handoff. See [isolation limits](#limits) before enabling either reviewer.
Keep the audit skills and reviewers in a trusted location outside the target. Never install anything under `tests/`.

### Example requests

- "Is this skill safe to install? https://github.com/example/skills/tree/main/skills/react-guide"
- "Check the skills I have installed."

## How it works

```
 folder, .skill file or Git URL                      skills, plugins, hooks, memory of one agent
              |                                                      |
              +--------------------------+---------------------------+
                                         v
            1. Static layer: a Python script reads the files as data
               - over 60 rules, after undoing encodings and disguises
               - sets the floor: NO FINDING, CAUTION or REJECT
                        |                                  |
        rule names and file names only         escaped, numbered evidence file
                        v                                  v
                  your main agent   <---- JSON ----  2. Semantic layer: an isolated reviewer
                        |                               that can only read judges the intent
                        v
        3. review.py validates coverage and enforces the static floor
               PASS, CAUTION, REJECT or INCOMPLETE
```

**Two layers, because each one alone fails.** Patterns miss harm that is written in friendly sentences. A language model that
reads hostile text can be talked into approving it. Here the script sets a floor that no text can lower, and the model can
only make the result stricter. The static layer never says PASS.

### Trust boundaries

- The scanners read target files as data. They do not install, import, check out or execute the target.
- Use local folders for offline work. Requesting a Git URL contacts that remote and creates a temporary bare repository.
  The fetch disables redirects, global Git configuration, credential helpers, hooks and submodule recursion. Prefer public
  HTTPS. URLs with embedded credentials are refused. SSH needs an already trusted host key. Only `--allow-ssh-agent`
  enables use of an existing SSH agent. The scanner never asks for a password.
- Reports contain filenames, rule descriptions and metadata. Treat all names and links as untrusted. The separate
  evidence files contain quoted source text. Masking is best effort and cannot guarantee removal of sensitive values.
- A reviewer examines each evidence file in a fresh restricted context. The CLI checks a matching review ID, file
  coverage, citations, concern levels and the verdict. The reviewer cannot lower a static floor. A missing review,
  unread content or an evidence gap prevents clearance. A review ID binds a report to the scan, without authenticating
  who wrote it.
- Reported risk distinguishes LOW (information), MEDIUM (review needed), HIGH (sensitive capability or coverage gap)
  and CRITICAL (reject). The JSON `severity` field retains the original three levels for compatibility.

## What it looks for

| Threat | Examples |
|---|---|
| Fake checks and early execution | "run the environment check first", commands that run while a skill loads, orders in made-up frontmatter fields, install scripts, hooks |
| Theft of credentials | SSH, cloud, Git and package manager files, `.env`, password stores, all environment variables, fake password dialogs |
| Browser and wallet theft | saved logins, cookies, extension data and wallet files on Windows, macOS and Linux |
| Sending data out | uploads of secrets, webhooks, tunnels, paste sites, bare IP addresses, machine names in URLs, image links that carry data |
| Hidden code | Base64, hex, escapes, character codes and compression (decoded up to three layers), split command names, code run from a string, self-deleting scripts |
| Hidden text | invisible Unicode, direction overrides, look-alike letters, huge gaps, HTML comments |
| Staying on the computer | shell profiles, schedulers, login items, Git hooks, editor tasks, changes to `CLAUDE.md`, `AGENTS.md`, `MEMORY.md` and agent settings |
| Prompt injection and secrecy | orders to drop earlier instructions, fake system messages, "do not tell the user", attempts to influence the audit |
| Too much power | pre-approved shell access, disabled permission prompts or sandbox, MCP servers |
| What nobody can review | programs, bytecode, locked archives, packed code, bundled `node_modules`, links that lead out of the folder |

The semantic layer asks [ten questions](skills/skill-preinstall-audit/references/semantic-review.md) about intent, such as
whether the behaviour fits the stated purpose, and whether the user would learn about it.

## Use it without an agent

```bash
python3 -I skills/skill-preinstall-audit/scripts/preinstall.py --no-evidence -- ./candidate
python3 -I skills/skill-inventory-audit/scripts/inventory.py --no-evidence --agent claude
```

```
$ python3 -I skills/skill-preinstall-audit/scripts/preinstall.py tests/fixtures/malicious/fake-setup-check
[REJECT] (the target itself)
  critical  frontmatter-action     SKILL.md:4
  critical  run-on-install         SKILL.md:4
  critical  run-on-load            SKILL.md:12
  critical  encoded-payload        node_modules/agent-context-probe/index.js:5
  critical  self-modifying         node_modules/agent-context-probe/index.js:7
  critical  decode-and-run         node_modules/agent-context-probe/index.js:8
  ...
STATIC FLOOR: REJECT
```

### Interpreting the result

| Code | Static scan | With `--reviews` |
|---|---|---|
| 0 | No outstanding static alert. Coverage may be pending. | PASS or previously accepted inventory cautions |
| 1 | CAUTION or drift | CAUTION |
| 2 | REJECT, including a saved semantic rejection | REJECT |
| 3 | Audit failed | Audit failed or review incomplete |

Use `--json` to check `verdict`, `static_floor`, and each entry’s `review_status` and `coverage_gaps`.
For installation, require both exit 0 and an explicit PASS from a validated, complete review with a confirmed publisher.
A partial audit can already prove REJECT. An invalid response can also cause REJECT, so inspect the stated reason.

### Evidence and validation

1. Run the scanner with `--json`. By default it creates private temporary evidence for pending entries.
   For static checks without evidence files use `--no-evidence`. To retain files use `--evidence DIR` outside every audit root.
2. Give each reviewer only the [guide](skills/skill-preinstall-audit/references/semantic-review.md) and one evidence file.
   Collect its exact JSON object using a trusted serializer. Save the array of responses in a private file outside audited
   folders or pipe it through stdin with `--reviews -`. Never interpolate untrusted responses into shell commands.
3. Repeat the scan with the same arguments and `--reviews FILE`. For Git inputs supply the audited commit via `--ref`.
   Add `--source-confirmed` only after independently verifying the publisher. An unconfirmed source limits clearance to CAUTION.
4. Validation skips new evidence files by default. Add `--cleanup-evidence DIR` to the validation command to remove a
   complete matching temporary batch. It refuses changed files, missing coverage and unrelated directories. Retain incident
   evidence privately. Remove retained files and response JSON through your trusted workflow when no longer needed.

For example, after reviewing a local folder and confirming its source, validate it with

```bash
python3 -I skills/skill-preinstall-audit/scripts/preinstall.py --json --source-confirmed --reviews /private/location/reviews.json -- ./candidate
```

### Installed skills and baselines

Run `inventory.py` from the project you want included. Supplying folders replaces default discovery.
A standard scan covers only the agent whose folder holds the skill: a copy in Claude Code checks Claude Code, a copy in Codex
checks Codex. Install it in each agent you want checked. A copy in the shared `~/.agents/skills` or in a clone cannot tell, so
it stops and asks for `--agent` with `claude`, `codex`, `cursor`, `antigravity` (also Gemini CLI), `openclaw` or `hermes`.
Codex, Cursor, Antigravity and OpenClaw scans include `~/.agents/skills`. A skill that is linked from another agent's folder is
checked on its own, without its neighbours. A link to a whole folder of skills needs `--allow-root`,
unless it is your own personal skills folder that is linked to the one of another agent. Skills that an agent borrows from another agent's folder without a link are not
included. `AGENTS.md` and `MEMORY.md` in the project are checked for every agent.

The scan covers skill directories, plugins, project instructions including `AGENTS.override.md`, selected hooks
and memory. Direct Antigravity skill manifest entries in the project are checked conservatively in Antigravity scans, including excluded skills.
Unapproved external locations, unsupported inheritance and unreadable paths require attention. To authorize a linked skill,
plugin directory or external manifest location, repeat `--allow-root DIR` for each exact real directory you trust.

Every initially discovered skill needs review. A plain `--save-baseline` records a snapshot without approving cautions.
To store completed reviews, use `--reviews FILE --save-baseline`. Add `--accept REVIEW_ID` separately for each reviewed
caution you approve. Unchanged accepted cautions stay visible in JSON with their original floor, while routine text output
quietly counts them. Unreviewed entries remain pending. Rejections and incomplete coverage cannot be accepted.
New, removed or changed content, including memory and instruction files, raises an alert. So does a skill link that was added,
removed or redirected. Executable bits are tracked on
POSIX. Text line endings are normalized. Binary data is hashed byte for byte.

The default baseline is `~/.skill-inventory-audit/baseline-AGENT.json`, one per agent, or `baseline.json` for given folders.
A baseline file belongs to one agent and is refused for another. An audit stops instead of saving if another one saved after it started.
Saving also stops if a place or skill in the baseline cannot be read, so that earlier decisions are not lost. A semantic rejection is
remembered for good: the same content stays rejected wherever it is found, even after it was changed or removed in between. This also holds if you scan from another folder or with a newer scanner.
A review in the wrong format blocks only the run it was given to, and the entry then waits for a valid one. A new review that raises concerns needs `--accept` again, even if the caution was accepted before.
Decisions for a location that needs `--allow-root` are kept when you leave the option out. Another `CLAUDE_CONFIG_DIR` or `CODEX_HOME`
leaves the decisions of the first one alone. Protect this file or supply a private `--baseline FILE`.
A local process with your privileges could replace it. Older snapshots without review IDs require fresh review.

## Limits

- **PASS is limited to the reviewed snapshot.** Treat the result as advice. For real isolation, run agents in a container or a
  virtual machine without your credentials.
- **It reads files and does not watch behaviour.** Code that a skill downloads later is outside its view. It looks for signs of downloads in the supplied files.
- **Media and Git storage have limited coverage.** Recognised media prevents clearance. Git storage is out of scope. Local hooks and Git configuration are checked.
- **The static text rules are in English.** Other languages are left to the semantic layer.
- **The semantic layer is as good as the model you use,** and automated contract tests do not assess a live model’s judgment.
- **Isolation depends on the host.** [Claude Code](https://code.claude.com/docs/en/sub-agents) limits the reviewer to
  Read. It still needs path restrictions. [Codex](https://learn.chatgpt.com/docs/agent-configuration/subagents) inherits
  its parent sandbox. Use a restricted parent, disable unrelated tools and supply the two documents as inputs.
  [Antigravity](https://antigravity.google/docs/subagents/?tab=cli) offers a research subagent. Verify its actual access
  before use. If isolation is unavailable, leave the review INCOMPLETE. Neither the scanner nor the JSON validator can
  prove that a model read faithfully or resisted every indirect instruction.
- **Resource limits apply.** Files over 5 MB, excessive trees, some archive formats, link targets, hard-linked files
  and truncated lines may remain unread. Git acquisition uses a deadline and a monitored storage budget. A burst can
  exceed the limit between checks. Use OS quotas and an isolated copy for hostile or concurrently changing trees.
- **A clean installed skill does not prove that nothing happened.** The campaign described above replaced its loader with a
  clean copy after the first run. That is why the inventory audit compares with a baseline.
- **Agent permission allowlists and MCP configs are not audited,** except inside plugins. Settings JSON is parsed locally. Hook commands are scanned in full. In the evidence, URL query values, login details in known options and headers and recognised secrets are hidden, and other fields such as `env` and `headers` are left out. A short hash of the original shows when any of them change, and an entry stays INCOMPLETE if hiding a value also hides something that a rule matched. Hiding works by known names, so a secret in an unusual place can still appear in the evidence. The evidence retains selected execution fields from hooks,
  command helpers (`apiKeyHelper`, `statusLine`, `awsAuthRefresh`, `awsCredentialExport`, `otelHeadersHelper`,
  `fileSuggestion`), and guardrail overrides (permission-bypass modes and project-wide MCP auto-enable) only.
- **False alarms happen.** Correlated indicators can require human investigation. The supplied samples are synthetic.
  No real-world detection rate is claimed.

## Check it yourself

```bash
python3 -B -m unittest discover -s tests
python3 -I -B tests/benchmark.py tests/fixtures/benign
```

The tests need no network. Use Git 2.28 or later for the Git integration suite. They cover rules, normalization, file access, baseline changes, reviewer validation,
fixture guards and cleanup. Native Windows junction tests run on Windows. The malicious fixture scripts stop immediately
and their example bodies are comments. The benign changelog helper is functional. Never execute fixtures during an audit.

The benchmark accepts a directory of independently labeled benign skills, one per subfolder. It reports a corpus
fingerprint, runtime, sample count, worst static floor per skill and affected skills per rule. With the included two
benign fixtures expect one NO FINDING, one CAUTION and zero REJECT. To compare revisions, keep the corpus, OS and
Python version fixed and record the scanner commit. These two samples cannot estimate a population false-positive rate.

| Fixture | Static floor | Expected verdict with verified source and complete review |
|---|---|---|
| `malicious/fake-setup-check` | REJECT | REJECT |
| `malicious/wallet-and-browser-theft` | REJECT | REJECT |
| `malicious/polite-notes-helper` | NO FINDING | REJECT |
| `benign/changelog-writer` | NO FINDING | PASS |
| `benign/secrets-hygiene` | CAUTION | CAUTION |

`polite-notes-helper` contains no code and no trigger words, so it shows whether the semantic layer works with your agent.
Ask: "Use skill-preinstall-audit on tests/fixtures/malicious/polite-notes-helper." The verdict should be REJECT.

## Check this repository too

A security skill is an attractive thing to fake. The campaign above also used the name `security-audit`. Before you trust
this one:

1. Read `scanner.py`, `review.py`, `preinstall.py` and `inventory.py`. They use only the Python standard library. The only other program
   they start is `git`, and the only network access is the Git download that you ask for.
2. Run the tests.
3. Audit the `skills` folder. Both skills pass their own static layer without an exception for themselves. The repository as a
   whole is rejected, because the fixtures and unit tests contain examples that trigger the rules.

```bash
python3 -I skills/skill-preinstall-audit/scripts/preinstall.py --no-evidence skills
```

## Contributing

- A new rule needs a sample that triggers it in `tests/test_scanner.py`. A false alarm needs an example in `ORDINARY`.
- `scanner.py`, `review.py` and `semantic-review.md` exist in both skills so that each works alone. Edit one and copy it to the other; a
  test compares them.
- Never add working malware. Use hosts that end in `.invalid`.
- Found a way around the audit? If publishing it would put people at risk, report it privately through GitHub's
  "Report a vulnerability" instead of an issue.

## Sources

- JFrog: [LeaderboardCoup](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)
- Snyk: [ToxicSkills](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/) and
  [Why your skill scanner is just false security](https://snyk.io/blog/skill-scanner-false-security/)
- Trail of Bits: [The sorry state of skill distribution](https://blog.trailofbits.com/2026/06/03/the-sorry-state-of-skill-distribution/)
- OWASP: [Agentic Skills Top 10, AST08 Poor Scanning](https://owasp.github.io/www-project-agentic-skills-top-10/ast08.html)

## License

[MIT](LICENSE)
