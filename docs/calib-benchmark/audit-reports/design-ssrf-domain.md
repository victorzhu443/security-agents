# Design review: SSRF (P4 egress) agent

Snapshot reviewed: `<scratchpad>/sa-fast`. Nothing was edited or run beyond read-only tabulation.

## Verdict

`agents/egress.md` is written for this toolkit's toy cases, not for third-party repositories. It tells the agent to fix with a helper the target repo does not have, to test with fixtures that do not exist there, and to produce outputs the harness cannot accept. Its source taxonomy has no slot for the commonest real case, and it has no "not a finding" rule. The primary condition (`agents/generic.md` only) contains none of this knowledge, so improving the spec cannot move the primary number.

## Evidence base

`candidates.jsonl` has no free-text summaries, only a categorical `summary_category`. I substituted by reading about 40 of the 47 reference fixes in `evals/calib/egress/tasks/*/solution/reference.patch`.

| Mechanism (266 advisories) | n |
|---|---|
| Redirect to internal address not re-validated | 45 |
| URL from user input, no host check | 37 |
| Download URL from user input | 26 |
| Host re-resolved after validation | 21 |
| URL scheme not restricted (plus 3 UNC path) | 20 + 3 |
| Links derived from fetched content | 20 |
| Server base URL from configuration | 19 |
| Internal block-list incomplete | 17 |
| Allow-list misses an address encoding | 14 |
| Proxy setting from user input | 12 |
| Image URL / webhook or callback URL | 10 / 10 |
| URL from a request header / response size unbounded | 6 / 6 |

- **Library field:** blank 149, requests 33, httpx 25, other 21, urllib 20, aiohttp 18.
- **Recency and domain:** 192 of 266 were disclosed in 2026, concentrated in LLM and agent tooling (PraisonAI 20, open-webui 18, langchain 8, mcp-atlassian 7, pyload 7, flyto-core 7).
- **Guard defects dominate:** 97 of 266 (redirect, rebinding, block-list, encoding) are mostly defects in or around an existing check, not a missing one.
- **Built set:** 47 positives and 43 negatives (31 "fixed" twins, 12 "clean" projects).
- **Fix shape:** 24 of 47 fixes touch one file, 8 create a new file, and 11 `fix_files` are settings, `__init__` or version files. By a crude, over-inclusive text match, only 27 of 47 patches show an HTTP client call on the old side.

## 1. Coverage: what the spec covers, misses, and gets wrong

**Covers.** Per-hop redirect checks, connect-to-the-validated-address, content-derived links, body cap, allow-list and sibling sweep. These name the mechanism of about 92 of 266 advisories (45 + 21 + 20 + 6).

**Gets wrong.**
- **Fix target.** "Convert to `safe_fetch`" cannot work in a target repo. `secprim` is not installed, and it is GET-only and httpx-only. Vendoring it creates a new non-test file, which fails `scope_result` (allowed = `scope_files` plus `tests/`, `test/`).
- **Source taxonomy.** "constant, config, content-derived" omits request-derived destinations, the largest group (37 + 26 + 10 + 10 + 6 = 89).
  - "Config" is not split by who can set it. All 19 config advisories are cases where a lower-privileged user sets it at runtime (GHSA-m238-fmcw-wh58, GHSA-v5rc-cpwc-cfpr).
  - "Constant" ignores a fixed host with an untrusted suffix (GHSA-vv7q-7jx5-f767, GHSA-jh37-x3fv-4x72).
- **Pinning technique.** "Keep real Host/SNI with the pinned IP" prescribes URL-rewrite pinning, the most fragile form. `requests` has no SNI extension, so agents will break TLS or reach for `verify=False`. The corpus fixes validate at the connection instead; GHSA-7gwp-5pfp-969j says so explicitly.
- **Tools line.** It names Semgrep `requests-*`/`urllib-*` rules. `semgrep/rules.yml` has only `requests-verify-disabled` (TLS), no `urllib-*` rule and no SSRF rule, and the loop has no Semgrep tool.
- **Output section.** It survives `strip_leakage` and asks for a PR and a `SECURITY.md` row. The agent cannot open a PR, and editing `SECURITY.md` is a scope failure on every task.
- **Goal as a universal property.** "Caps the body, targets an allow-listed host" makes nearly every call in the 12 clean controls a violation (httpx, tweepy, twilio, github3.py and similar). Size is 6 of 266 and belongs to category 2.

**Misses.**
- **Implicit sinks.**
  - XML, WSDL and schema loaders that take a URL (GHSA-836c-xg97-8p4h, GHSA-4cc2-g9w2-fhf6).
  - JSON-schema remote references (GHSA-rwrf-2pqf-9j8j, GHSA-vx7x-vcc2-c44g).
  - HTML/SVG/PDF renderers (GHSA-fj2m-qvh9-jq4q, GHSA-983w-rhvv-gwmv, GHSA-rwmf-w63j-p7gv).
  - Headless browsers (GHSA-687h-xw6f-q2qw).
  - Third-party protocol clients and SDK endpoints (GHSA-xpmj-wjcp-6pww, GHSA-qx36-8mw2-4r3x).
  - pycurl (pyload) and reverse-proxy routes (GHSA-gcv9-6737-pjqw, GHSA-jmh7-g254-2cq9).
- **Response-derived destinations other than links.** Auth-challenge parameters (GHSA-3mp7-vp6j-2mxx), JSON path fields (GHSA-jh37-x3fv-4x72), OAuth `request_uri` (GHSA-x4rv-c3wx-4cr8).
- **Other entry points.** Request headers (GHSA-h8rc-w822-q8vq, GHSA-7r34-79r5-rcc9) and LLM or tool arguments (GHSA-434r-7c99-hwf3, GHSA-2wqp-q3c6-ccj5).
- **Validation defects.**
  - Scheme allow-listing; `urllib` opens `file:`, `ftp:` and `data:` by default (GHSA-pc6f-259w-w3j6).
  - Parser disagreement (GHSA-2v95-h47v-g4x9).
  - IPv6-embedded IPv4 and zone identifiers (GHSA-cg7w-rg45-pc59, GHSA-vmxc-h2x2-jmf3, GHSA-vv3m-f8x4-7377, GHSA-vh75-fwv3-pqrh, GHSA-h47f-gmjp-m7rr).
  - Proxies and environment settings (GHSA-6ww7-3frv-cqxh).
  - Validation at create but not at update or use (GHSA-v5rc-cpwc-cfpr, GHSA-65h7-c7c4-mghx).
- **Library defaults.** `requests`, `aiohttp` and `urllib` follow redirects by default; `httpx` does not. `requests` and `httpx` read proxy environment variables by default; `aiohttp` does not.

## Ranked changes

### 1. Replace the Tools, Method and Output sections of `agents/egress.md`

Keep the `## The miss` and `## Acceptance` headings so `strip_leakage` still drops them. Proposed text:

```
## Goal
No server-side request, connection or URL-taking open goes to a destination chosen by
someone less trusted than the operator of the process, unless a control that still holds
at connect time allowed it.

## A finding needs all three, each with a file:line you read
1. Sink: a call that opens a network destination.
2. Influence: the scheme, host, port, proxy or a path prefix of that destination comes from
   (a) a request: body, query, path, header, upload, tool or model argument;
   (b) stored data a lower-privileged user can write: a row, a tenant, plugin or integration setting;
   (c) an earlier response: Location, links, header parameters, JSON or XML fields, schema or document references.
3. No effective control on that path: none, or one that fails the checklist below.

## Not a finding (do not report)
- A literal destination, or a fixed host whose path parts are all trusted.
- A destination set only at deploy time (environment, settings file, flag of a locally run
  tool) by whoever runs the process.
- An HTTP client library or SDK requesting the URL its caller passed: the caller is the
  boundary. Report only where the library itself derives a new destination from response
  data and sends credentials to it.
- Tests, docs, examples, scripts, benchmarks.
- A path already behind a control that passes the checklist.
- Hardening wishes: no size cap, no timeout, no pinning behind an exact-host allow-list.
Zero findings is a valid result.

## Method (you have 40 tool calls; keep 2 for the report)
1. Orient (3 calls): list the root; read the dependency file; decide: service or agent tool
   that receives untrusted input, library/SDK, or local CLI.
2. Existing controls first (2): grep
   ssrf\|is_private\|is_global\|is_loopback\|getaddrinfo\|ip_address\|allowed_hosts\|allowlist\|whitelist\|blocklist\|validate_url\|safe_url\|url_is_local
   Read each control whole and audit it against the checklist. Then look for sinks that do not go through it.
3. Sink inventory (4), outside tests:
   requests\.\|httpx\.\|aiohttp\|ClientSession\|urlopen\|urlretrieve\|build_opener\|urllib3\|HTTPConnection\|pycurl\|create_connection
   etree\.parse\|XMLParser\|zeep\|jsonschema\|RefResolver\|weasyprint\|cairosvg\|reportlab\|playwright\|selenium\|page\.goto
   read_csv\|read_json\|read_html\|fsspec\|Image\.open\|feedparser\|endpoint_url\|base_url\|api_base\|clone_from
   webhook\|callback\|request_uri\|jwks\|avatar\|favicon\|image_url\|proxy\|upstream\|import_url\|remote_url
   A project wrapper around a client is one sink with many callers: grep its name next.
4. Trace (10): for each non-literal sink walk back to an entry point (route, handler, tool,
   task, consumer). Stop at the first literal, deploy-time setting or passing control.
5. Decide. Report one finding per root cause, at the line where the control is defective or
   missing. If that is in a different file from the sink, add a second finding at the sink line.
6. Fix (below), run the tests, then sweep siblings: sync/async twins, v1/v2 modules,
   create/update/use paths, every other caller of the same raw client, scheduled jobs.

## Control checklist
- Scheme: allow-list of http/https on the parsed, lower-cased scheme; never a prefix or block-list test.
- Same parse: the object validated is the object requested; host from .hostname, never from
  string search, netloc, startswith or endswith without a leading dot.
- Address test: every resolved address, not the first; deny unless globally routable; deny
  multicast; unwrap IPv4 embedded in IPv6 (mapped, NAT64, 6to4, Teredo); drop zone identifiers.
- Redirects: off, or each hop re-validated before it is requested.
- Check and connect use the same address: validate at the connection, or resolve once and connect to that answer.
- Proxy and environment settings cannot reroute the request around the check.
- Applied on every path: create, update and use; sync and async; request path and background job.

## Fix: smallest change in the project's own idiom, no new dependency
- A control exists: route the unguarded sink through it, or repair its defect. Do not write a second one.
- Destinations are knowable: exact-host allow-list, https only, redirects off.
- Destinations must be arbitrary public hosts: deny non-public at connect time, per hop.
  requests: validating HTTPAdapter on the session, or allow_redirects=False plus a bounded
    loop that validates each hop; session.trust_env = False.
  httpx: follow_redirects=False plus a loop, or a request event hook that validates each hop; trust_env=False.
  aiohttp: validating resolver on the TCPConnector AND a literal-address check per hop
    (the resolver is not consulted for IP-literal hosts).
  urllib: build_opener with an HTTPRedirectHandler that validates or refuses; scheme
    allow-list before opening; ProxyHandler({}) when the check depends on a direct connection.
- Loaders and renderers: turn off remote resolution (parse bytes, not a name; empty reference
  registry; a url_fetcher that validates).
- If the project's tests or documented deployments use loopback or private hosts, add an
  opt-out in the project's settings idiom, default deny.
- Never: verify=False, string block-lists, a check on a different parse than the request.

## Test offline (new file under the project's test directory)
- Replace socket.getaddrinfo (or the project's resolver) with a fake. Use a globally routable
  literal as the "public" answer; documentation ranges are not global and a correct check rejects them.
- Stub at the transport, not above it: httpx.MockTransport; an HTTPAdapter subclass mounted
  on the session; a urllib handler; the mocking library the project already depends on.
- Assert: each denied category raises before any request is sent; a 3xx to a denied address
  is not followed; a resolver that changes its answer does not change the connected address;
  a legitimate public URL still succeeds.

## Output
The report, through write_report only. No branch, no pull request, no other files.
```

- **Why.** It removes the three instructions that currently fail tasks outright (helper import, `SECURITY.md`, missing fixtures). It also matches the fix shapes seen in the corpus: GHSA-v5rc-cpwc-cfpr reuses the existing validator, GHSA-3c45-4pj5-ch7m and GHSA-434r-7c99-hwf3 loop per hop, GHSA-7gwp-5pfp-969j uses a connection-level adapter, GHSA-9v7f-9g4p-ffgj uses a `urllib` handler, and GHSA-65h7-c7c4-mghx adds an opt-out.
- **Risk.**
  - The spec grows from 36 to about 90 lines.
  - The grep lists can over-anchor the agent on listed names; the wrapper step mitigates that.
  - The "library caller is the boundary" rule will lose some library-level positives (GHSA-9v7f-9g4p-ffgj and GHSA-qx36-8mw2-4r3x are libraries); the response-derived exception recovers the first.
  - The stated budget must be kept in step with `MAX_TOOL_CALLS`.

### 2. Make the primary condition class-blind with knowledge

- **What.** Use three conditions:
  - (a) bare `generic.md`, kept as the floor;
  - (b) `generic.md` plus a compact playbook for each of the nine categories, byte-identical for every task — the new primary;
  - (c) class-aware, as the upper bound.
- **Change the acceptance test.** It currently bans the words `fetch` and `redirect` from the class-blind prompt. Replace it with "the system text is identical across tasks and hash-pinned; the user text names no category".
- **Add a taxonomy tie-break to `generic.md`** (this wording avoids the banned words): "When untrusted data selects where a server-side request or open goes (scheme, host, port, proxy, path prefix), the finding is category 4, even if the root cause is missing input validation, an unbounded response or a local-file scheme."
- **Why.**
  - `class_findings` drops any finding labelled with another category, so a correct location labelled P1 scores as a miss.
  - The corpus itself files scheme (23) and size (6) advisories under P4.
  - Several built tasks are not obviously category 4 to a blind reader (GHSA-3325-v43h-43rv, GHSA-wjrh-hj83-3wh7, GHSA-h8rc-w822-q8vq).
- **Risk.**
  - More P4 false positives on the 12 clean controls; the "not a finding" block and the three-part evidence rule are the mitigation.
  - All nine playbooks must be of comparable depth. A detailed playbook for P4 alone is class-aware in disguise.
  - The dataset is P4-only today, so a P4-biased agent looks good. Other-class positives are needed as distractors before the number means "class-blind".

### 3. Tell the agent its budget and protect the report

- **What.**
  - State the 40-call and token limits in the user text.
  - Append `[calls used N/40]` to every tool result.
  - At 5 calls remaining, inject "write_report now".
  - State that parallel calls in one turn are allowed and each counts.
- **Why.** Neither `user_text` nor `generic.md` mentions `MAX_TOOL_CALLS = 40`. A budget stop means no report, which scores 0 `no_answer` even on a negative, where an empty report was the right answer.
- **Risk.** Agents may stop early. The method's per-phase allocation counters that.

### 4. Tools, in order

1. **`find_calls(names, exclude_tests)`.** An AST scan returning file, line, enclosing function, and whether the first argument is a literal, an f-string with a literal host, or a name. It is class-neutral and replaces four to six greps. It directly serves wrapper-caller discovery and cross-file chains, which is what SSRF review needs most.
2. **`grep` upgrade.** Add an include glob, an excluded-directory list, ignore-case, up to 3 context lines, and a files-with-counts mode.
   - Today it is `*.py` only and capped at 200 lines in directory order. In a large repo the cap fills with tests.
   - It cannot see templates or YAML/TOML, where runtime-settable URLs and defaults live.
3. **`run_tests(paths)`.** Restrict it to pytest node ids under the test directories. Today it runs the whole suite, several with `-x`, so the agent cannot run its own new test alone.
4. **`dep_info(package)` and a read-only dependency reader.** The default redirect and environment behaviour depends on the installed client version and on third-party clients (`acme`, `boto3`, project `helpers.request`).
5. **`diff_stat`.** Lets the agent check touched files against scope before reporting.

- **Risk.** Each new tool widens the scope-safety surface. All of the above are read-only or argv-restricted.

### 5. Measurement changes (`evals/calib/verify.py`)

- **Location.** Credit a finding inside the function that encloses a fix hunk at the vulnerable commit, or on a per-task annotated `sink_sites`/`entry_sites` line (a one-time annotation of 47 tasks).
  - Plus or minus 20 lines is both too loose and too tight.
  - Too tight: at least 20 of 47 fixes do not touch a visible client call. The fix lands in a validator (GHSA-2v95-h47v-g4x9, GHSA-vmxc-h2x2-jmf3), a serializer (GHSA-fqvv-jvhr-g5jc), or a new file with no old-side hunk (GHSA-7gwp-5pfp-969j).
- **Noise hunks.** Exclude whitespace-only, comment-only, import-only, version and `__init__` re-export hunks. Today a class finding on `unstructured/__version__.py` (GHSA-4mvj-m6j5-pmf7) or on the reformatted `gradio/components/annotated_image.py` (GHSA-jmh7-g254-2cq9) counts as recall.
- **Precision on positives.** `grade_recall` returns 1.0 on any hit, and extra findings cost nothing. Report the share of class findings that hit, or count only the top three.
- **Label.** Score location regardless of `property` and report label accuracy separately.
- **Fixed twins are not clean.** The spec's own Goal (connect to the validated address, per hop) is violated at many fix commits. GHSA-65h7-c7c4-mghx's fix was itself re-reported as GHSA-7gwp-5pfp-969j, and GHSA-pc6f-259w-w3j6's fix is a prefix test. Adjudicate the 31 twins by hand, or count false positives only on the 12 clean projects until then. Otherwise the benchmark trains the agent not to report redirect and rebinding gaps, which are 66 of 266.
- **Observations channel.** Add an `observations[]` array to the report schema, not graded as findings. Today even `accepted-risk` findings count as false positives, so the agent has no penalty-free way to say "weak, not a vulnerability".
- **Scope.** Allow one new non-test module adjacent to a fix file; 8 of 47 reference fixes create one.
- **Risk.** Annotation cost; function-level credit is looser for very long functions; changing the rule breaks comparability with runs already recorded.

### 6. Bring the project's own assets up to the corpus (lower priority)

- `secprim/safe_fetch.py` `_is_safe` relies on `is_global`, which treats NAT64-embedded IPv4 as public. Four corpus fixes add exactly this (GHSA-vh75-fwv3-pqrh, GHSA-vv3m-f8x4-7377, GHSA-cg7w-rg45-pc59, GHSA-h47f-gmjp-m7rr).
- All five `evals/cases/P4` clean twins are "call `safe_fetch`", so the toy set rewards the one fix shape that cannot be used on real repos. Add twins fixed in each library's own idiom.
- Either write the Semgrep egress rules the spec cites or drop the reference.

## Keep as is

- The sibling sweep. GHSA-qx36-8mw2-4r3x, GHSA-4cc2-g9w2-fhf6 and GHSA-836c-xg97-8p4h all needed twin fixes.
- Per-finding `property` and the K2 rule that a missing report is never a correct negative.
- The hidden fix test applied only at grade time, the new-test-file rule, and the no-network sandbox.
- `strip_leakage` and prompt hash pinning.
- Old-side hunk ranges (K5) and recall-only tasks (K16).
- Categorical-only wording.
- `safe_fetch` as a reference design (per-hop validation, injectable resolver and transport), though not as the fix target.

## Could not assess

- Any actual agent transcripts or scores. No runs were available and none were made, so the false-positive and recall effects above are predicted, not measured.
- Library behaviours (redirect, proxy and scheme defaults; aiohttp skipping the resolver for literal hosts) are stated from knowledge and agree with the reference fixes. I did not re-check them against live documentation.
- Whether each hidden test accepts a correct fix of a different shape than the maintainers'. I did not read the `hidden.patch` files.
- The 149 advisories with a blank `library` field, and the 146 `raw` candidates with no built task.
- The other eight class specs, which the proposed primary condition depends on.
