# CHANGELOG

A readable, per-session, file-level record of the build. **Git is the source of truth**; this file
is the summary. Each entry lists only the paths that changed in that session.

Entries are appended at the end of every session and at every milestone completion.

---

## 2026-08-21 — M5: the hardened detonation sandbox and the supervisor contract

**Milestone 5 is complete.** Delivers SR-DET-01…15 and SR-SUP-01…11: a one-shot detonation
container holding no secrets and no route to the control plane, and the supervisor/courier
that is the only thing between that container's output and the platform. M4 built the
boundary; this is the thing the boundary was built around.

**The whole channel is two files, so the parser is the control.** SPEC.md §3.2 removes the
network path deliberately, which leaves a job descriptor written inward and a result read
outward. Everything an attacker in the sandbox can say to the control plane, they say
through `ilip.detonation.contract` — so it is written as if it were the only control,
because for that direction it is. Hand-written validation rather than Pydantic, and not for
speed: Pydantic's job is to be accommodating, and here every accommodation is a hole. `"5"`
must not become `5`, an unknown field is a refusal rather than a warning, and every refusal
carries a machine-readable reason because SR-SUP-11 turns it into a security alert rather
than a log line.

**SR-SUP-08 is satisfied by construction, not by a check.** The requirement says the
supervisor must bind results to the job it launched and *ignore* identity fields in the
result. Ignoring is the weaker reading. `ValidatedResult` has no `submission_id`, no
`trace_id`, no `tenant_id` — a result carrying one is refused as an unknown field, and a
forged submission id cannot be expressed at all. There is no comparison a later refactor
could drop, because there is nothing to compare: the record's ids come from the descriptor
the supervisor itself wrote.

**Path confinement is a file descriptor, not a string.** The job root is opened once as a
directory fd and every read is `openat(dirfd, name, O_NOFOLLOW|O_NONBLOCK)`. The name is a
single path component, so there is nothing for `..` to traverse *through*; `O_NOFOLLOW`
makes the kernel refuse a symlink atomically, so swapping a file for a link after a check
gains nothing; and resolving against a descriptor means replacing the job directory itself
does not move the target. `realpath` appears nowhere — it answers a question about a moment
that has already passed.

**Five defects, four of which were hangs or crash-loops.** Worth naming because each was
found by something other than a passing test, and three were invisible to the unit suite.

`O_NONBLOCK` is load-bearing and was found by a test hanging. Opening a FIFO read-only
*blocks until a writer appears*, so a named pipe in the out directory would have hung the
supervisor before the `S_ISREG` check could reject it, for as long as the sandbox cared to
leave it there.

`asyncio` treats a subprocess as finished only once it has exited **and** every pipe has
reached EOF — so killing `docker wait` while a grandchild still holds its stdout leaves the
`await` pending for the grandchild's lifetime. That turns SR-DET-07's hard kill into a
suggestion. The CLI now runs in its own process group, the group is killed, and the wait is
bounded.

The supervisor crash-looped against a perfectly healthy Redis. A blocking `XREADGROUP` asks
the server to hold the connection and send nothing until it has news; the client's socket
timeout came from `ILIP_REDIS_TIMEOUT_SECONDS`, short *on purpose* because an abuse control
that cannot reach Redis must fail fast. Block 2000 ms, socket deadline 2.0 s — not a race
usually lost but one that can never be won, on every idle poll. Both numbers look reasonable
in isolation, live in different modules, and only interact when the queue is *empty*, which
is the state no test with a job in it ever reaches.

`Path.mkdir(mode=...)` is masked by the process umask. Under the umask this was first run
with — `0007` — the input directory asked to be `0o755` was created `0o750`, "other" lost
traverse, and the sandbox could not enter `/job` to read its own descriptor. Correct from
outside the container, `PermissionError` inside, and whether it happens at all is decided by
something not in the repository. `chmod` after `mkdir`; the modes are now pinned under a
deliberately hostile umask, because asserting them under the ambient one would pass for the
same reason the bug did.

**A proxy that wants credentials must challenge, not refuse.** The first real detonations
came back as forbidden pages that read like policy decisions. A browser never volunteers
`Proxy-Authorization`; it sends the request bare and attaches credentials only after a **407
Proxy Authentication Required** naming a scheme it understands. The gateway answered 403, so
Chromium never retried and a correctly configured proxy password was never sent. Fail-closed
means "nothing gets out without a valid token" — it does not mean "refuse in a way no client
can recover from". A bare request is now challenged; a *wrong* credential still gets 403,
because re-challenging a client that has already answered invites a retry loop.

That failure also exposed a weak test: `test_a_benign_page_produces_a_validated_bound_record`
asserted only that the agent finished its pass, which a sandbox reports just as cheerfully
after navigating to a 403. It now asserts the evidence a successful load actually produces —
a 200 at the end of the chain, and a DOM snapshot among the artifacts.

**Chromium's own sandbox is off, and that is the honest trade.** SR-DET-04 requires every
capability dropped and none added; Chromium's zygote needs `CLONE_NEWUSER`, which the default
seccomp profile blocks. Rather than re-arm the browser's sandbox by weakening the
container's, the container *is* the sandbox — and the acceptance suite proves it from the
inside: `CapEff` and the bounding set both zero, `NoNewPrivs` 1, `Seccomp` 2, uid 10001,
every rootfs write refused, `/tmp` writable but `noexec`, and no route to Postgres, Redis,
MinIO, the API, or any metadata address.

**Verified**

- `make test` — 1685 passed, 12 skipped, 1 xfailed (138 deselected)
- `make test-integration` from a clean `down -v` — 138 passed, 0 failed, 0 skipped, in 136s

**Added**

- `src/ilip/detonation/contract.py` — the job descriptor and the strict result schema
- `src/ilip/detonation/caps.py` — the caps profile (SR-DET-09), named on the queue and
  numbered here, so a job cannot widen its own limits
- `src/ilip/detonation/agent.py`, `__main__.py` — the in-sandbox agent
- `src/ilip/supervisor/collector.py` — `openat`-based confinement, caps before reading,
  UUIDv4 artifact keys (SR-SUP-04…07)
- `src/ilip/supervisor/runner.py` — the launch flags as data, and the external kill
- `src/ilip/supervisor/service.py` — lease → materialise → launch → collect → bind
- `src/ilip/supervisor/isolation.py` — class detection and the fail-closed minimum
- `src/ilip/supervisor/jobdir.py`, `alerts.py`, `__main__.py`
- `deploy/images/detonation.Dockerfile`, `supervisor.Dockerfile`
- `tests/unit/detonation/`, `tests/unit/supervisor/` — the schema corpus, the symlink and
  traversal corpus, the caps, the isolation policy, the external timeout, and the two
  environment-dependent defects above
- `tests/security/test_sr_det_container_hardening.py` — the flags, on default specs
- `tests/security/test_sr_sup_09_10_deserialisation.py` — an AST rule, not a grep
- `tests/integration/test_m5_detonation.py` — the escape surface, from inside

**Updated**

- `src/ilip/egress/proxy.py` — Basic proxy authentication, and a 407 challenge when no
  credential is offered
- `src/ilip/intake/redis_backend.py` — `RedisStreamConsumer`, acknowledging after the work
  rather than at lease time, and `lease_socket_timeout` so a blocking read cannot be given a
  deadline shorter than its own block
- `src/ilip/core/config.py` — the detonation and supervisor settings, and a boot-time
  refusal of an unrecognised `min_isolation_class`
- `deploy/compose/docker-compose.yml` — the supervisor on `control` only, and the sandbox
  image in a `build-only` profile
- `deploy/fixtures/fixture_site.py` — `/set-state`, `/read-state`, `/hang`
- `tests/unit/egress/test_sr_egw_11_fail_closed.py` — the challenge replaces the bare refusal
- `Makefile` — `make build-detonation`
- `pyproject.toml`, `.env.example`, `scripts/gen_dev_env.py`, `README.md`, `MILESTONES.md`,
  `CHANGELOG.md`

---

## 2026-08-20 — M4 follow-up: two logic errors in the gateway's own code

Two defects found by probing the M4 code rather than by a failing test. Both sit in M4's own surface,
so they belong to M4's review cycle rather than to a later milestone. They were originally committed
together with the SR-SC-02 supply-chain work; that half is deliberately **not** here — it rewrites CI
and every Dockerfile, and a change that size has no business riding along on a two-file correctness
fix. It waits on its own review, and the SR-SC-02 xfail therefore still stands.

**The userinfo check ran after the authority split.** `user:pass@evil.tld` on a proxy request line
made `_split_authority` rpartition on the wrong colon and refuse the target as `malformed_authority`.
Still a refusal, and nothing unsafe was ever connected to — but the reason was wrong, and here the
reason is the product. `https://paypal.com@evil.tld` is precisely the deception this platform exists
to identify; filing it under "parse error" means the connection log, which is the record an analyst's
conclusions are checked against, describes a phishing URL as a typo. The check now runs before the
split, and four parametrised shapes assert the *reason* rather than only the status.

**`ILIP_EGRESS_LISTEN_HOST` defaulted to `0.0.0.0`.** The gateway holds an interface on a routable
network, so that default is an open proxy for any deployment that does not override it. The Compose
file does override it — the shipped stack was never exposed — but a default that is wrong in the
unsafe direction is the one nobody notices, and the topology test asserting the Compose value is not
`0.0.0.0` was checking the deployment while the code still shipped the hazard. It defaults to
loopback now: a deployment that forgets gets a gateway nothing can reach, which is a loud failure
rather than a silent exposure.

**Verified**

- `make test` — 1352 passed, 12 skipped, 1 xfailed (116 deselected). The six new tests account for
  the rise from M4's 1346; the xfailed one is SR-SC-02, still open by design.
- `make test-integration` from a clean `down -v` — 116 passed, 0 failed, in 103s.

**Updated**

- `src/ilip/egress/proxy.py` — the userinfo check precedes the authority split
- `src/ilip/core/config.py` — `egress_listen_host` defaults to `127.0.0.1`
- `tests/unit/egress/test_sr_egw_11_fail_closed.py` — the refusal *reason* for four userinfo shapes,
  that no connection is attempted, and that the listen default is not a wildcard bind
- `CHANGELOG.md`

---

## 2026-08-19 — M4: the egress gateway and the network boundary

**Milestone 4 is complete.** Delivers SR-EGW-01 to SR-EGW-11: a purpose-built egress gateway, the
four-network Compose topology, and the tests that prove a container on the detonation network cannot
reach anything on the control plane. M4 precedes M5 deliberately — the containment boundary is built
and proven *before* the first hostile page is ever loaded, because building the sandbox first would
mean running attacker-controlled code against an unproven boundary.

**Resolve once, screen the whole answer, connect to what was screened.** Every DNS-rebinding bypass
lives in the gap between the address a filter checked and the address a socket used, and that gap is
closed structurally rather than by care: `screen_target()` returns a `ScreenedTarget`, which carries
`addresses` and has no `resolve()` and no hostname-only constructor, and the connect path takes one.
There is no second lookup for a TTL-0 flip to happen in, because there is nothing to call. The
rebinding test asserts the number — resolution happened *once* — rather than sleeping between the
check and the connect and hoping the record flipped, which is a test that passes on a fast machine
for the wrong reason.

**Every answer, not the first one.** A hostname with one public and one private A record is refused
whole. Connecting to a permitted answer and ignoring the rest leaves the outcome to resolver
ordering, and resolver ordering is something the attacker configures.

**Why a purpose-built proxy rather than Squid or Envoy** (SPEC.md §11.3, and this is the argument for
it). An ACL language expresses "deny 10.0.0.0/8", which sounds like the requirement and is not: it
screens the address the resolver happened to return *to the ACL evaluation*, and leaves the connect
path free to resolve again.

**The corpus is the requirement's own list, plus every spelling a browser accepts.** `2130706433`,
`0x7f000001`, `0177.0.0.1` and `127.1` all reach loopback through `inet_aton` and are hostnames to
`ipaddress.ip_address` — so a filter that asks Python decides they are names, resolves them, and
connects to 127.0.0.1 having concluded the target was public. That parser now lives in
`ilip.core.addresses` and is shared with intake, because the gateway has to reach the same conclusion
about a *redirect* target and two copies of it would be one implementation and one bug. IPv4-mapped,
NAT64, Teredo and 6to4 are refused outright even when the embedded address is public: every one of
those encodings exists precisely so that one layer sees IPv6 and another sees IPv4, and refusing the
shape is cheaper than being right about which layer wins.

**The escape hatch, and its walls.** SPEC.md §12.1 requires fixture pages served offline so tests
never depend on live malicious sites — and a Docker bridge is RFC1918, so *some* private space has to
be reachable in dev. `ILIP_EGRESS_ALLOW_NETWORKS` is narrow in two directions at once: an address
must be inside a configured network *and* its only objection must be that it is private. Fifteen
parametrised cases assert that an operator writing `0.0.0.0/0` still cannot reach loopback,
link-local, the metadata addresses, CGNAT, multicast or any embedded form — and `Settings` refuses a
non-empty value outside dev/test entirely.

**Three transfer controls, because there are three attacks and none of them stops the others.** A
large response is stopped by a byte cap. A decompression bomb is not — it is small on the wire, so
the cap reads "10 KB" while the process decompressing it dies — so the meter runs on the
*decompressed* stream, incrementally, because a check performed after decompressing is a check
performed by the crash. Slowloris is stopped by neither, being small *and* slow: a peer dribbling one
byte every few hundred milliseconds resets an idle timer forever, so the control is a wall clock on
the whole exchange. The ratio cap is measured against a realistic corpus rather than a repeated
string; the first draft of that test used 30,000 copies of one paragraph, compressed at 336:1, and
was asserting that the guard tolerates something it should refuse.

**Header hygiene is subtractive; the fingerprint is additive.** `X-Forwarded-For`, `Forwarded`, `Via`
and `X-Real-IP` are *removed* rather than appended to — the opposite of what a normal reverse proxy
does, and the whole difference between a proxy that serves a user and one that quarantines a page.
The egress token is stripped too: forwarded to the target it becomes a token the target can replay.
Cookies are deliberately **kept**, and that is a decision rather than an omission: the profile is
fresh per submission, so every cookie on this path was set by the target during the run and is part
of the behaviour under analysis. There is no user cookie in the zone to protect, because none is ever
put there.

**The gateway has no management surface at all**, which is the cheapest way to satisfy "unreachable
from the detonation network's management surface" (SR-EGW-09). `/healthz` returns two fields and
nothing else; every other path is a 404, including under POST/PUT/PATCH/DELETE, so a future "debug
endpoint just for operators" fails a test rather than a review. A denial returns a *category*
(`private`), never the matched CIDR — otherwise the zone could map the operator's network by
submitting addresses and reading the refusals.

**Fail-closed is the absence of a code path, not a mode.** With no signing key the gateway boots,
answers `/healthz` with `egress_ready:false`, and makes no connections at all — it does not fall back
to unauthenticated egress, because a detonation with no egress is a failed job and a detonation with
unpoliced egress is an open proxy. An unresolvable host, an unreachable upstream, an unparseable
response head and an exceeded budget all end the same way.

### The boundary is the topology, not a policy

Four networks, and `internal: true` on `detonation` is doing more work than any rule could: the
bridge is created with no default route, so nothing on it can address the internet, the host, the
metadata service, or any other Docker network. The integration probes distinguish *refused* from
*unreachable* precisely because a boolean would erase the distinction that matters — refused means
something answered, which means a route existed.

The gateway binds its listener to a static address on the detonation subnet rather than `0.0.0.0`. It
also holds an interface on `egress`, and a listener on every interface would be an open proxy
reachable from the one network that already has internet access. `ILIP_EGRESS_CLIENT_NETWORKS` is the
belt to that brace.

The kernel-level half of SR-EGW-02 ("blocked at the gateway **and** at the network layer") is an
iptables chain written by the container entrypoint, which then `setpriv`s to uid 10001 — root holds
NET_ADMIN for as long as it takes to write the rules, and the gateway process never has it. Docker's
embedded resolver lives at 127.0.0.11, so the rules permit that address *before* denying 127/8; a
blanket loopback denial placed first removes all name resolution, and the gateway then fails every
lookup for a reason that looks nothing like a firewall rule. `EGRESS_FIREWALL_MODE=enforce` refuses
to start the container if the rules cannot be installed, because one control instead of two should be
a refusal rather than a log line.

`tests/security/test_sr_egw_01_topology.py` is the fast-loop gate beside the integration one. Nobody
deletes a network; what happens is that a service acquires one more connection than it had and
`detonation` appears in a `networks:` list that already contained `control`. That is a one-line diff
that works perfectly and dissolves SPEC.md §3.2, and it should fail in the commit that introduces it.

### Four defects the tests found while being written

**The head reader handed body bytes to the header parser.** A socket read returns whatever the kernel
has, which for any small response is the head *and* the body in one buffer — so `parse_response_head`
was given a fragment of the entity and reported the message malformed. Every response that arrived in
a single packet failed. The reader now returns the head and the remainder, and the relay starts from
the right byte.

**A redirect to a scheme with no default port was refused as a malformed authority.** `ftp://host/`
and `file://localhost/` produced `malformed_authority` rather than `scheme_not_allowed`, because the
authority was split before the scheme was judged. The scheme is now enough on its own — and it has to
be, since there is no default port to invent for a scheme the gateway will not speak.

**A short-delivered body was logged as complete.** An origin declaring `Content-Length: 100000` and
sending five bytes ended the relay loop through the normal exit. The browser holds less page than the
server said it was sending, and a verdict drawn from a partial document has to know the document was
partial — otherwise an attacker who controls where the cut falls controls what the analyser sees.

**A request carrying both `Content-Length` and `Transfer-Encoding` was accepted.** The response path
refused that ambiguity from the first draft; the request path read the `Content-Length` and ignored
the rest. That is CL.TE request smuggling *from inside the detonation zone, through the component
that exists to screen it*. Both shapes are now refused: with a `Content-Length` beside it the message
has two endings, and without one the body is chunked while the gateway sets its own framing on the
way out.

### What the Compose-backed run then found

Six more defects, none of them visible to the unit suite, and the two that
matter most were in code the unit suite had covered — badly.

**The connection log crashed on every single record.** `ConnectionRecord.as_dict()`
carries an `event` key; structlog's keyword for the log message is also `event`; passing both is a
`TypeError`. It was raised on the connection path, so it took the handler with it: the caller got a
closed socket instead of a refusal and the gateway logged a traceback instead of a decision — the
exact opposite of SR-EGW-08, from the component whose logs are supposed to be the *facts* against
which the sandbox's claims are checked. Every test above used `RecordingConnectionLog`, which appends
to a list, so none of them reached the real sink. The one test that named it inspected its source
text. There is now a test that configures the real pipeline, emits, and parses the line back,
parametrised over every `EgressEvent` — because the defect was in the one line every event goes
through.

**The kernel rules broke the gateway's own DNS.** Docker's embedded resolver is at 127.0.0.11, which
the rules already exempted; what they did not exempt is the resolver *forwarding* the queries it
cannot answer locally, which it does over the same loopback on a port it picks. Permitting
`--dport 53` was tried and the packets still rejected were UDP to another port. The symptom was a
lookup whose A record resolved perfectly well reporting `Temporary failure in name resolution`,
because the unanswered AAAA came back SERVFAIL. UDP within 127/8 is now permitted and TCP is not,
which keeps the half with security content: an SSRF-to-loopback is an HTTP connection.

**`cap_drop: [ALL]` stopped the container dropping root.** Dropping privilege is itself privileged —
`setpriv` needs SETUID and SETGID — so the entrypoint failed with `setresuid: Operation not
permitted` and the container restart-looped. Both are added and neither survives the uid change; the
integration suite reads `CapEff: 0` out of `/proc/1/status` rather than taking it on trust.

**A shared job id made the suite fail seven tests the gateway had judged correctly.** One
module-scoped token meant one job id, and the redirect-hop counter is per job — so the eleventh
redirect test was refused with `redirect_loop` whatever it was testing. Each test is its own
detonation job and now gets its own id, with a random suffix because job state outlives the token by
fifteen minutes and a suite that only passes when it has not been run recently is a suite nobody
trusts. The loop guard itself is now asserted deliberately, against the running gateway.

**Two harness bugs that presented as security results.** The probe helper passed multi-line Python
through `sh -c`, where `\n` inside double quotes stays a literal backslash-n — Python got a syntax
error, the probe printed nothing, and "no output" reads exactly like "the network is unreachable".
And `socket.create_connection` sat outside the `try`, so the one test that *stops* the gateway died
before printing its result. Both were producing the right answer for the wrong reason.

**The dev stack's wall clock is shortened to 30s**, and only there. It is the budget a slowloris has
to exhaust before the connection dies, so at the shipped 120s default that fixture costs two minutes
on every CI run. A real deployment keeps the default.

Fast gate: **1346 passed, 12 skipped, 1 xfailed** (was 898/12/1).
Integration: **116 passed, 0 skipped** (was 56), from a clean `down -v` through `make test-integration`.

**Created**

- `src/ilip/egress/__init__.py`, `__main__.py`
- `src/ilip/egress/policy.py` — the address, scheme and port policy (SR-EGW-02)
- `src/ilip/egress/resolver.py` — gateway-side DNS and address pinning (SR-EGW-03, 04)
- `src/ilip/egress/proxy.py` — the gateway itself (SR-EGW-01, 04, 05, 09, 11)
- `src/ilip/egress/http.py` — message framing; refuse rather than repair
- `src/ilip/egress/budgets.py` — byte, time and decompression caps (SR-EGW-10)
- `src/ilip/egress/fingerprint.py` — header hygiene and the outbound profile (SR-EGW-06, 07)
- `src/ilip/egress/tokens.py` — per-job egress tokens
- `src/ilip/egress/connlog.py` — the connection log (SR-EGW-08)
- `src/ilip/core/addresses.py` — one reading of an IP literal, shared with intake
- `deploy/images/egress.Dockerfile`, `egress-entrypoint.sh`, `egress-firewall.sh`
- `deploy/images/fixtures.Dockerfile`
- `deploy/fixtures/fixture_site.py`, `echo_server.py` — test-only targets (SPEC.md §12.1)
- `tests/unit/egress/conftest.py` — a real gateway on a real socket
- `tests/unit/egress/test_sr_egw_02_ip_policy.py` — the hostile-address corpus
- `tests/unit/egress/test_sr_egw_03_04_resolution_and_pinning.py`
- `tests/unit/egress/test_sr_egw_05_redirects.py`
- `tests/unit/egress/test_sr_egw_06_07_fingerprint.py`
- `tests/unit/egress/test_sr_egw_08_09_log_and_surface.py`
- `tests/unit/egress/test_sr_egw_10_budgets.py`
- `tests/unit/egress/test_sr_egw_11_fail_closed.py`
- `tests/unit/egress/test_http_message_framing.py`
- `tests/security/test_sr_egw_01_topology.py` — the fast-loop gate on the boundary
- `tests/integration/test_m4_egress.py` — the acceptance tests, run inside the detonation network

**Updated**

- `src/ilip/core/config.py` — the egress settings; production refuses a non-empty allow-list
- `src/ilip/intake/urls.py` — the IPv4-spelling parser moved to `ilip.core.addresses`
- `deploy/compose/docker-compose.yml` — the `detonation` and `egress` networks, the gateway, the
  fixture services, and the probe that stands in for a detonation container until M5
- `scripts/gen_dev_env.py`, `.env.example` — `EGRESS_TOKEN_SECRET` and the gateway knobs
- `Makefile` — lint, format and the SQL gate now cover `deploy/`
- `pyproject.toml` — `deploy` under mypy; `S104`/`S311` allowed in tests, where they are corpus data
  and a seeded generator rather than a bind address and a weak RNG
- `tests/integration/test_stage1_stack.py` — the M1 assertion that the detonation network does *not*
  exist is inverted rather than deleted; a removed test is indistinguishable from one that was
  quietly failing
- `README.md`, `MILESTONES.md`, `CHANGELOG.md`

---

## 2026-08-19 — M3: intake API, queue, and abuse controls; real persistence

**Milestone 3 is complete.** Delivers SR-API-01 to SR-API-10 and replaces
`ilip.api.state.Store` — the in-memory stand-in M2 labelled as one — with Postgres, a
SQLAlchemy Core data-access layer, and Redis Streams. The M2 rules did not change; only the
container they were held in.

**The single data-access layer (SR-API-03).** `ilip.db.repositories.Repositories` is constructed
*with* a tenant and writes that tenant into the `WHERE` clause itself. The tenant is not a parameter
of the query methods, because a parameter is something a caller can pass the wrong value for, and
"pass the tenant you were given" is the instruction that gets followed correctly nineteen times.
Exactly two queries run before a tenant is known — the credential lookups — and they are module-level
functions named so, each returning the tenant that then binds everything else. The isolation tests
are behavioural rather than structural: two tenants are seeded with deliberately colliding device
SIDs, URLs and idempotency keys, and neither can see the other. A test asserting that each method's
compiled SQL mentions `tenant_id` would pass for a predicate comparing the column to itself.

**Every statement is a Core construct (SR-API-02).** `scripts/check_sql.py` is the static gate the
requirement names: it refuses `text()` with anything but a literal, `execute()` with a computed
string, and any SQL-shaped literal assembled with an f-string, `%`, `+` or `.format()`. It refuses
the *shape* rather than judging each case, because injection does not arrive as a deliberate
concatenation — it arrives as an f-string in a filter that "only ever takes an enum", six months
before somebody routes a query parameter into that enum. Six planted cases prove it fires and four
clean ones prove it does not fire on the supported patterns; a gate that refuses correct code gets
suppressed, and a suppressed gate protects nothing.

**URL canonicalisation.** One spelling per resource, because every alternative spelling is a fresh
detonation, a fresh dedup entry, and a fresh URL for a caller trying to outrun the rate limiter.
Case, default ports, dot segments, percent-encoding, trailing host dots, IDN, and the non-dotted-quad
IPv4 forms (`2130706433`, `0177.0.0.1`, `0x7f.0.0.1`, `127.1`) all fold together; `%2F` deliberately
does not, since decoding a reserved delimiter changes which resource is named. Userinfo is neither
accepted nor rejected but **stripped and flagged**: `https://paypal.com@evil.tld` is exactly the
deception this platform exists to analyse, so refusing it would blind the product to its own use
case — while the userinfo half may also be a real credential, which must not reach the detonation
zone or a log line. The malformed corpus found one crash, now fixed: a lone surrogate reached the
percent-encoder and raised `UnicodeEncodeError` from inside canonicalisation.

**Dedup suppresses the detonation, never the record.** Twenty people click one phishing mail: twenty
attributable submissions, one detonation, nineteen rows carrying `dedup_of`. Collapsing them would
save a row and lose the answer to "who else clicked this", which is the first question an incident
responder asks. Dedup is charged against the rate limit like any other request — it saves the *fleet*
work, not the caller their quota, and exempting cache hits would make the limit trivially avoidable.

**Idempotency is a different control and has a different mechanism (SR-API-09).** The key is
client-chosen, scoped to (tenant, subject), and a replay carrying the same key with a *different* URL
is a 409 rather than a second answer — otherwise the key becomes an alias between two different
submissions. A replay is checked before anything is charged, so a network blip does not become a
lockout precisely when the client is already struggling.

**Rate limits are a sliding-window counter, not a fixed window (SR-API-06).** A fixed window admits a
full allowance in the last second of one window and again in the first second of the next — twice the
configured rate, through a limiter reporting compliance. There are three scopes because there are
three abuses: a compromised account floods as one user, a compromised endpoint agent floods as one
device across every user who logs into it, and a misconfigured integration floods as the whole tenant
while staying under both. Refusals do not consume budget, so `Retry-After` stays truthful and a
badly-written retry loop is not punished more than a patient attacker.

**The concurrency cap is derived from the queue, not from a counter (SR-API-06, SR-API-07).** The
first design incremented a Redis counter at intake and left the supervisor (M5) to release it — which
means a slot stranded by every crashed worker and a release protocol spanning two milestones.
In-flight is now `XPENDING` on the consumer group: leased and unacknowledged, which is exactly the
set of running detonations once the supervisor exists, with nothing to leak. Queue depth is lag plus
pending rather than `XLEN`, because a stream keeps entries after they are acked and its length only
grows — backpressure on `XLEN` would become permanent within a day.

**The job payload carries no identity.** SPEC.md §3.2 gives the detonation zone no network path back
to the control plane; a job descriptor naming the submitter would hand it the attribution data by
another route. The key set is asserted exhaustively rather than by a denylist, because the realistic
failure is not a decision to send identity — it is somebody adding `user_id` so a worker can write a
nicer log line.

**Uniform errors (SR-API-05).** One shape, and no path produces a stack trace, a DSN, a SQL fragment
or the submitted value echoed back. The validation handler is replaced because pydantic's default
body includes `input`, which turns a 422 into a reflection of attacker-controlled content into
whatever reads the response. The trace id *is* returned: it is the one piece of internal state safe
to hand out and the only one that makes a support conversation possible.

**Request caps at the ASGI layer (SR-API-08).** `Content-Length` is checked before a byte is read,
*and* the body is counted as it streams — a chunked request declares no length, so a length check
alone is a control an attacker skips by omitting a header. The refusals happen before the application
is entered, where no exception handler exists, so the error shape is built twice and a test asserts
the two agree.

### Three defects found while building this, each fixed at its cause

**The API connected to Postgres as the database owner.** Every grant in
`001_audit_append_only.sql` applies to `ilip_app`, so the append-only restriction was being applied to
a role the application was not using: a correct migration, a passing test suite, and an unprotected
running system. `deploy/sql/000_app_role.sh` now gives `ilip_app` a login from a generated password,
Compose points `ILIP_POSTGRES_DSN` at it, and the role holds no `CREATE` and **no `DELETE` anywhere** —
nothing the API does needs a row removed. The integration suite asserts it by using that role's own
privileges.

**`audit_event`'s primary key could not hold two tenants.** The chain is per tenant and each starts at
sequence 0, so `seq` as a global primary key collides the moment a second tenant writes its first
entry. Single-tenant deployments (D-01) never reach that, which is precisely why it had to be found by
a test rather than in production. Now `PRIMARY KEY (tenant_id, seq)`.

**The route-coverage gate was enumerating nothing.** `test_every_protected_route_is_covered` walked
`app.routes` looking for `.path`; this FastAPI version wraps `include_router` in an `_IncludedRouter`
that has none, so the loop saw three opaque objects, collected an empty set, and passed. A coverage
gate that enumerates nothing passes forever. It now descends into included routers and asserts it
found something.

A fourth, smaller one: the first attempt at auditing a *refused* request opened a second database
connection and deadlocked against the first's write lock — five seconds per rejected submission on
SQLite, and pool exhaustion under load on Postgres. `Repositories.record_refusal` now does it on the
same connection: roll back what the request had pending, append the entry, commit. One consequence is
deliberate — the session touch performed during authentication goes with the rollback, so a refused
request does not slide the caller's idle timeout.

### Deviation from the plan, recorded

`ILIP_TRUST_INBOUND_TRACE_HEADER` was to be enabled in M3 for authenticated callers. It stays off.
Middleware runs before authentication, so it cannot know whether a caller is authenticated, and
adopting a submitter's trace id lets them file their traffic inside somebody else's investigation or
collapse every request onto one id. The claim is *recorded* instead, as `submission.client_trace_id` —
the same treatment the endpoint's claimed clock already gets. The client can correlate its own logs
with ours; it cannot choose our correlation id.

Two smaller ones: `SubmissionCreateRequest.context` was written and removed before commit — it was
accepted and silently discarded, and a field the API takes but drops is a lie to the client. And
`RecordLogonRequest.identity_id` is a documented exemption in `DECLARED_EXEMPTIONS` rather than a
judgement call in a review: it names the person who logged on, reported by an agent that is not that
person, which is a subject being described rather than a caller claiming an identity.

**Also fixed:** the secret-scan gate could not pass with its fallback engine. `scripts/secret_scan.sh`
calls detect-secrets an always-runnable control, but four pre-existing lines — three test fixtures and
two comments in `.gitleaks.toml` — were allowlisted for gitleaks only. Marked with the pragma both
engines honour, so the gate is green whichever one is installed.

### What the Compose-backed run then found

The integration suite could not be run when the code above was written — the Docker daemon was
stopped. Run afterwards, it surfaced three more defects, all in the deployment and the harness rather
than in the application:

**Postgres would not start.** `deploy/sql` was mounted into the image's
`/docker-entrypoint-initdb.d`, which is the idiomatic arrangement and does not survive this
repository: a bind mount carries the *host's* file modes, git tracks only the executable bit, and this
checkout's directory is `0770`, so the container's unprivileged postgres user gets
`Permission denied` on the directory and the container never becomes healthy. Whether the database
starts would have depended on the umask of whoever cloned the repo. The mount is gone;
`000_app_role.sh` is now `000_app_role.sql`, and `make migrate` — reading the files from the host,
where they are readable by definition — is the single path by which schema reaches the database. It
runs as the owner, which is the only role that may create anything, and `make test-integration` calls
it between bringing the stack up and testing.

**Two M1 log assertions had been running on borrowed environment.** Both invoked
`docker compose logs` without `--env-file`. Compose resolves `.env` relative to the *project*
directory, which defaults to the compose file's own directory rather than the repository root, so the
command failed on interpolation and returned empty output — which reads to the caller as "the log said
nothing" rather than "the command did not run". Worse,
`test_container_logs_contain_no_credentials` skipped itself unless somebody had exported
`POSTGRES_PASSWORD`, so the one assertion that the deployment does not leak its own database password
was conditional on an export nobody performs. It now reads `.env` directly, always runs, and covers
all four of the stack's credentials rather than one.

**The M3 integration module was not repeatable inside its own window.** Every run used one token
subject, and the rate-limit key *is* the subject id — so a second run within sixty seconds exhausted a
budget the first run had spent, and seven tests failed for a reason that had nothing to do with what
they assert. The subject is now random per run, and the module clears the limiter before it starts. A
suite that only passes when it has not been run recently is a suite nobody trusts.

Fast gate: **896 passed, 12 skipped, 1 xfailed** (was 635/10/1).
Integration: **56 passed, 0 skipped** (was 28 passed, 1 skipped), from a clean `down -v` through
`make test-integration`, and green on an immediate second run.

**Created**

- `src/ilip/db/__init__.py`
- `src/ilip/db/tables.py`
- `src/ilip/db/engine.py`
- `src/ilip/db/repositories.py`
- `src/ilip/intake/__init__.py`
- `src/ilip/intake/urls.py`
- `src/ilip/intake/limits.py`
- `src/ilip/intake/queue.py`
- `src/ilip/intake/redis_backend.py`
- `src/ilip/intake/submissions.py`
- `src/ilip/api/errors.py`
- `src/ilip/api/schemas.py`
- `src/ilip/api/routes/submissions.py`
- `scripts/check_sql.py`
- `deploy/sql/000_app_role.sql`
- `deploy/sql/002_core_schema.sql`
- `tests/unit/db/test_sr_api_03_data_access_layer.py`
- `tests/unit/db/test_schema_matches_the_migrations.py`
- `tests/unit/intake/test_sr_api_08_url_validation.py`
- `tests/unit/intake/test_sr_api_06_rate_limits.py`
- `tests/unit/intake/test_job_payload_carries_no_identity.py`
- `tests/unit/api/test_sr_api_intake.py`
- `tests/unit/api/test_sr_api_04_05_10_request_surface.py`
- `tests/security/test_sr_api_02_parameterised_sql.py`
- `tests/integration/test_m3_intake.py`

**Updated**

- `src/ilip/api/app.py` — engine, queue and limiter wiring; the intake-posture startup line
- `src/ilip/api/deps.py` — one connection per request; the tenant comes from the credential
- `src/ilip/api/middleware.py` — request caps (SR-API-08) and CSP (SR-API-10)
- `src/ilip/api/routes/identity.py` — async, repository-backed, explicit request models
- `src/ilip/core/config.py` — intake limits, pool sizing, tenancy; production refuses a SQLite DSN
- `deploy/sql/001_audit_append_only.sql` — the primary key is per tenant
- `deploy/compose/docker-compose.yml` — the API connects as `ilip_app`
- `scripts/gen_dev_env.py`, `.env.example`, `Makefile` (`make sql`, `make migrate`), `pyproject.toml`
- `tests/conftest.py` — a real database per test, seeded through the real repositories
- `tests/unit/api/test_route_authorization.py` — rewritten against storage; the enumeration fixed
- `tests/unit/test_api_health.py` — the unauthenticated surface, with intake in it
- `tests/unit/audit/test_sr_aud_03_db_grants.py` — the per-tenant primary key
- `tests/integration/conftest.py` — shared `psql`, `redis_cli`, `compose_logs` and `env_value` helpers
- `tests/integration/test_stage1_stack.py` — the log assertions read `.env` instead of the ambient
  environment, so the SR-OBS-05 credential check runs rather than skipping
- `.gitleaks.toml`, `tests/security/test_sr_sc_06_secret_scanning.py`,
  `tests/unit/identity/test_local_auth_argon2.py`, `tests/unit/identity/test_sr_id_05_devices.py` —
  fallback-engine allowlist parity
- `CHANGELOG.md`

**Deleted**

- `src/ilip/api/state.py` — the M2 stand-in, replaced by `ilip.db.repositories`

---

## 2026-08-13 — Fix: the API container could not start (uvicorn `--log-config /dev/null`)

Closes the M1 defect recorded in the stage 3 entry. The API container crash-looped on every boot, so
the Compose-backed API tests had never been runnable.

**The cause.** `--log-config /dev/null` was intended to stop uvicorn installing its own logging
configuration over the structlog pipeline. But uvicorn dispatches on the file extension: with no
recognised suffix it falls through to `logging.config.fileConfig`, which refuses an empty file with
`RuntimeError: /dev/null is an empty file`. An empty *file* is not an empty *configuration*, which is
what was wanted.

**The fix.** `deploy/images/uvicorn-logging.json` — a valid dictConfig declaring `version` and
`disable_existing_loggers: false` and nothing else. uvicorn applies it, installs no handlers of its
own, and `_route_stdlib_logging` in `ilip.core.logging` then routes uvicorn's loggers through the
same scrubber as ours. Dropping the flag entirely would also have booted, but uvicorn would have
installed plaintext handlers, and an unredacted DSN from an asyncpg connection error would reach the
log stream (SR-OBS-05). The intent was right; only the mechanism was wrong.

**Two packaging faults found while fixing it**, both worth recording because they present as
something other than what they are:

- `COPY` preserves the build context's file mode. This repo's checkout carries 0660, so the config
  landed unreadable by the unprivileged runtime user — `Path ... is not readable`. Now `--chmod=0444`,
  explicit rather than inherited, so a different umask cannot reintroduce it.
- `COPY --chmod` also applies to the directories it creates, and 0444 on a directory omits the
  traverse bit. That presents as `Path ... does not exist`, because the path cannot be walked at all.
  `/etc/ilip` is now created ahead of the COPY with `chmod 0555`.

**Result.** The API container reports healthy. Every log line is JSON, uvicorn's own
`Started server process` and access lines included — better than the original arrangement, where
those would have been plaintext. `/healthz` answers 200 and `/session` answers 401, so the M2 routes
are live in the container and refusing unauthenticated callers.

Fast gate: 635 passed, 10 skipped, 1 xfailed. **Integration: 28 passed** — up from 10, since the 18
Compose-backed API tests can now run for the first time. `test_container_logs_contain_no_credentials`
executed rather than skipping.

**Created**

- `deploy/images/uvicorn-logging.json`

**Updated**

- `deploy/images/api.Dockerfile`
- `CHANGELOG.md`

**Deleted**

- *(none)*

---

## 2026-08-13 — M2 stage 3: device identity, the timeline, the audit chain, and the routes

**Milestone 2 is now feature-complete.** Third of three stages. Delivers SR-ID-05, SR-ATTR-01 to
SR-ATTR-04 and SR-AUD-01 to SR-AUD-04, and wires stages 1 to 3 into FastAPI behind per-endpoint
authorisation.

**Durable device identity (SR-ID-05, SR-ATTR-02).** Enrollment consumes an admin-issued or
MDM-derived credential — single-use, expiring, hashed at rest — and there is deliberately no
self-service kind, because "the device asked nicely" is not a credential. Resolution is strictly
ordered: enrollment ID, then machine SID, then hardware UUID. The order is by forgeability rather
than convenience — the enrollment ID is issued by us, the machine SID survives a rename but not a
re-image, and the hardware UUID is reported by the endpoint and spoofable by anything running as
SYSTEM. A test asserts a weaker identifier cannot shadow a stronger one, which is the attack the
ordering exists to stop. **Hostname is never consulted**, so the rename-the-host test resolves to the
same device, and two machines that share a recycled hostname stay distinct.

**The device-usage timeline (SR-ATTR-03).** `device_session` intervals, half-open, never rewritten
after they close. The obvious design — a `current_user` column on the device — is what the model
avoids, because reassignment would overwrite the answer to every question about the past. The tests
drive a shared kiosk through three users and then a fourth, and assert that "who was on this machine
at 07:00" still answers *alice*. The handover instant belongs to the session starting then: without a
stated convention a boundary event is attributed to two users or to none, and both are wrong in an
investigation.

**The audit chain (SR-AUD-01, SR-AUD-02).** Each entry hashes its own content plus its predecessor's
hash. Fields are **length-prefixed** before hashing, not separator-joined — with a separator,
`actor_id="alice", target="artifact"` and `actor_id="alicearte", target="fact"` hash identically, so
an attacker controlling one field could forge a different entry with the same hash. There is a test
for exactly that pair. Detection covers editing, re-hashing after an edit (the link to the *next*
entry catches it), reordering, insertion, and deletion from the middle or the tail.

**The limitation is asserted, not hidden.** Truncating the *head* leaves a chain that verifies
perfectly, because the evidence those entries existed went with them. No self-contained log can see
this. There is a test named `test_truncating_the_head_is_invisible_without_an_anchor` that passes by
*not* raising, so the gap cannot be quietly forgotten, and `head_checkpoint` produces the external
anchor that closes it.

**Append-only in the database (SR-AUD-03).** `deploy/sql/001_audit_append_only.sql`: the `ilip_app`
role gets INSERT and SELECT and nothing else, plus a trigger that raises on UPDATE/DELETE regardless
of who asks. Two layers because the realistic regression is a later migration saying `GRANT ALL`, not
a deliberate `GRANT DELETE`. Verified twice — unit tests assert what the migration says, and
`tests/integration/test_sr_aud_03_append_only.py` runs it against the real Postgres and confirms the
app role is refused UPDATE, DELETE and TRUNCATE while the trigger stops even the owner. **10/10
integration assertions pass against live Postgres.**

**ECS and OCSF (SR-ATTR-01, SR-ATTR-04).** An event that cannot name its trace, device, user and
logon session refuses to construct, rather than being dropped at emit time. The server clock is the
event time; the endpoint's claimed time is retained separately, with the skew surfaced — an
endpoint's clock is set by whoever controls the endpoint, and an attacker who picks the timestamp can
sort their actions to before the alert that caught them. Both shapes are total functions of the
envelope rather than one derived from the other, and a test asserts they agree field by field.

**Route wiring.** Ten authenticated endpoints, each declaring exactly one permission. The
authorisation sweep is exhaustive — every endpoint against every role, compared to the matrix — so a
route that forgets its dependency fails even though the matrix is correct, which is the failure a
matrix-only test cannot see. A separate test enumerates the app's routes and fails if one has no
authorisation test at all. Denied requests are audited: auditing only successes leaves a probing
insider invisible. Requests carrying both a cookie and a bearer token are refused rather than ranked.

Retention is configurable via `ILIP_AUDIT_RETENTION_DAYS`, default 365 (SR-AUD-04), and is a *query*
rather than a delete — pruning breaks verification from sequence 0, so the decision stays where an
anchor can be written first.

`ilip.api.state.Store` is an in-memory stand-in for the persistence layer arriving in M3, and is
labelled as one. The rules it holds — the chain, the tokens, the sessions — are the real
implementations; only the container is temporary.

**Unrelated pre-existing breakage found while running the stack:** the API container does not start.
`deploy/images/api.Dockerfile` passes `--log-config /dev/null` to uvicorn, which this pinned uvicorn
rejects with `RuntimeError: /dev/null is an empty file`. It is an M1 defect, untouched by this stage,
and it means the Compose-backed API tests cannot currently run. Postgres, Redis and MinIO come up
healthy, which is why the SR-AUD-03 integration test could be verified.

Fast gate: 635 passed, 10 skipped, 1 xfailed (was 427). Integration: 10 passed against live Postgres.

**Created**

- `src/ilip/identity/devices.py`
- `src/ilip/identity/device_sessions.py`
- `src/ilip/audit/__init__.py`
- `src/ilip/audit/chain.py`
- `src/ilip/audit/events.py`
- `src/ilip/api/deps.py`
- `src/ilip/api/state.py`
- `src/ilip/api/routes/identity.py`
- `deploy/sql/001_audit_append_only.sql`
- `tests/unit/identity/test_sr_id_05_devices.py`
- `tests/unit/identity/test_sr_attr_03_device_timeline.py`
- `tests/unit/audit/test_sr_aud_01_02_chain.py`
- `tests/unit/audit/test_sr_aud_03_db_grants.py`
- `tests/unit/audit/test_sr_attr_01_04_event_shapes.py`
- `tests/unit/api/test_route_authorization.py`
- `tests/integration/test_sr_aud_03_append_only.py`

**Updated**

- `src/ilip/api/app.py`
- `src/ilip/core/config.py`
- `tests/unit/test_api_health.py` — the M1 attack-surface guard asserted the whole schema was three
  read-only endpoints. Rewritten to assert the property it was actually protecting: the
  *unauthenticated* surface is still those three, and every other route returns 401 without a
  credential.
- `CHANGELOG.md`

**Deleted**

- *(none)*

---

## 2026-08-13 — Spec conformance: machine-token format and the analyst allowlist grant

Corrects the two deviations from SPEC.md recorded during stage 2. In both the spec was right and the
code was wrong, so the code moved. No behaviour here is new capability; it is the removal of two
places where the implementation was quietly more permissive than the design.

**Machine-token format (§8.1).** `ilip_<prefix>_<secret>` becomes the specified
`ilip_<env>_<key_id>_<secret>`. Done now, while the answer to "how many tokens are in the wild" is
still zero — the same change after issuance is a migration with a compatibility window, and a
compatibility window that accepts the old three-segment form makes the environment segment optional,
which is the same as not having it.

The `env` segment is enforced rather than recorded. `verify_token` now requires the environment the
deployment is running as, and checks it against *both* the presented token and the stored record.
Checking only token-against-record would accept a production database snapshot restored into
staging, because that snapshot brings the matching rows with it — the case the second half exists
for. An environment mismatch raises the same `token not recognised` as every other failure and is
asserted into the existing indistinguishability test: telling a caller their token is valid somewhere
else confirms the credential is live.

`prefix` is renamed `key_id` after the spec, and `parse_token` returns a named triple. Verification
now also confirms the presented `key_id` matches the record it was looked up against, so a lookup
bug cannot become an authentication bug.

**Analyst allowlist rights (§8.2).** The matrix granted `analyst` `allowlist_change` outright where
the spec gives *propose*. Split into `allowlist.propose` (analyst, admin) and `allowlist.change`
(admin only). The distinction is the control: the allowlist is what stops a verdict from blocking a
legitimate domain org-wide (§7.3), and an analyst investigating an incident is simultaneously the
person best placed to judge a domain and the person with the clearest motive to unblock the one
domain the incident is about. `allowlist.propose` is also on the machine-token denylist — a leaked
integration token should not be able to fill the review queue.

Fast gate: 427 passed, 1 xfailed (was 401).

**Created**

- *(none)*

**Updated**

- `src/ilip/identity/tokens.py`
- `src/ilip/identity/rbac.py`
- `tests/unit/identity/test_sr_id_machine_tokens.py`
- `tests/unit/identity/test_rbac_matrix.py`
- `CHANGELOG.md`

**Deleted**

- *(none)*

---

## 2026-08-12 — M2 stage 2: OIDC + PKCE, Argon2id local auth, session timeouts

**Milestone 2 is still not complete.** Stage 2 of three; stage 3 is listed at the end.

Delivers SR-ID-01 and SR-ID-06, plus the analyst-mode local auth M2 calls for.

**OIDC (SR-ID-01).** Authorization Code + PKCE, S256 only — `plain` is not offered, because when the
authorization request is the thing being intercepted the challenge *is* the verifier. ID-token
validation checks signature, `iss`, `aud`, `exp` and `nonce`, each of which is individually the whole
of the security in some attack: without `aud`, a token minted for a different relying party on the
same IdP is accepted, which is why "but it's signed by our IdP" is not sufficient. Algorithm
confusion is refused structurally — the permitted algorithms are an asymmetric-only allowlist checked
*before* key selection, so `alg: none` and the HS256-with-the-RSA-public-key trick never reach a
verifier that could be confused. Keys are resolved from the JWKS by `kid` on every call, so IdP key
rotation does not invalidate logins mid-flight.

**A design flaw the tests forced out:** PyJWT validates `exp`/`iat` against the process clock and
offers no override, so the `now` argument was a lie — expiry tests would have passed or failed
depending on what time the suite ran. Time claims are now checked explicitly against the injected
clock, and PyJWT's own time verification is disabled.

**Argon2id local auth.** Analyst/demo mode only: `assert_local_auth_permitted` raises in staging and
production, so the demo shortcut cannot quietly become the production login path (SPEC.md §8.1).
Verification runs the KDF against a dummy hash even when the account does not exist — skipping it
turns response latency into a user-enumeration oracle, and the test asserts the dummy hash is
actually consumed rather than trusting the comment.

**Sessions (SR-ID-06).** Idle *and* absolute timeouts. The absolute one gets the most coverage
because it is the one usually missing: a test drives a session through eight hours of activity every
ten minutes and asserts it still dies. Logout revokes server-side — deleting the client's cookie only
asks the client to forget a credential an attacker already copied. Session identifiers are stored
hashed, and the stored hash is explicitly tested as not being accepted as the identifier.

**Remaining for stage 3:** device enrollment and durable device identity (SR-ID-05, SR-ATTR-02),
the `device_session` timeline (SR-ATTR-03), the hash-chained append-only audit log with
tamper-detection and DB grants (SR-AUD-01…04), ECS/OCSF event shapes (SR-ATTR-01, SR-ATTR-04), and
wiring all of stages 1–3 into FastAPI routes with per-endpoint authorisation. Two deviations found
against SPEC.md while reading it for this stage are noted there too — see the commit message.

Fast gate: 401 passed, 1 xfailed.

**Created**

- `src/ilip/identity/oidc.py`
- `src/ilip/identity/passwords.py`
- `src/ilip/identity/sessions.py`
- `tests/unit/identity/test_sr_id_01_oidc.py`
- `tests/unit/identity/test_sr_id_06_sessions.py`
- `tests/unit/identity/test_local_auth_argon2.py`

**Updated**

- `CHANGELOG.md`

**Deleted**

- *(none)*

---

## 2026-08-12 — M2 stage 1: RBAC matrix and machine tokens

**Milestone 2 is not complete.** This is the first of three stages; see *Remaining* below.

Delivers SR-ID-02, SR-ID-03, SR-ID-04, SR-ID-07 and SR-ID-08, with the exhaustive authorisation
matrix that M2's done-when calls for.

- `ilip.identity.rbac` is the single authorisation decision point. `Principal` is frozen and can
  only be built from server-side state, so SR-ID-07 ("no request may carry its own role") is a
  property of the type rather than a check someone has to remember.
- The machine-token denylist is re-applied on **every request**, not just at issuance — reclassifying
  a permission as approval-only disarms every token already in the wild, with nothing to hunt down.
- Machine tokens are hashed at rest with a non-secret lookup prefix, carry a mandatory expiry with a
  365-day ceiling, and are revoked by producing a new record rather than mutating the old one.
  Expired, revoked and wrong-secret all raise the identical error, asserted by test: distinguishing
  them tells an attacker whether a credential ever existed and whether it once worked.
- The matrix suite restates all four roles by hand rather than importing `ROLE_PERMISSIONS`. Deriving
  the expectation from the implementation yields a test that agrees with any typo, including one that
  hands `role.assign` to `user`.

Two bugs the tests caught in the code they were written against:

- `parse_token` split on every `_`, but the secret half is base64url and legitimately contains one —
  so roughly half of all valid tokens were rejected, nondeterministically.
- The `noqa` explaining an S105 suppression was itself parsed as a `noqa` directive.

**Environment fix:** the venv copied from drive_d had `.venv/bin/pip` still shebanged to the old
drive_d interpreter, so `pip install` wrote to one site-packages while `python` read from another —
installs reported success and imports failed. Use `python -m pip` in this checkout.

**Remaining for M2:** OIDC Authorization Code + PKCE with full ID-token validation (SR-ID-01),
analyst-mode local auth with Argon2id, session absolute/idle timeouts (SR-ID-06), device enrollment
and durable device identity (SR-ID-05, SR-ATTR-02), the `device_session` timeline (SR-ATTR-03),
hash-chained audit log (SR-AUD-01…04), and ECS/OCSF event shapes (SR-ATTR-01, SR-ATTR-04). The
dependencies those need are pinned here so the next stage does not have to re-run the toolchain.

Fast gate: 322 passed, 1 xfailed.

**Created**

- `src/ilip/identity/__init__.py`
- `src/ilip/identity/rbac.py`
- `src/ilip/identity/tokens.py`
- `tests/unit/identity/__init__.py`
- `tests/unit/identity/test_rbac_matrix.py`
- `tests/unit/identity/test_sr_id_machine_tokens.py`

**Updated**

- `CHANGELOG.md`
- `requirements/base.in`, `requirements/base.txt`
- `requirements/dev.in`, `requirements/dev.txt`

**Deleted**

- *(none)*

---

## 2026-08-12 — History purge: the leaked PAT removed from every commit

`git filter-repo --path TXT.txt --invert-paths` over the whole history. The token had been revoked
already; this closes the residual exposure and unblocks CI, which scans full history and had been
failing on every push.

- **`ae870ef` no longer exists.** Its entire content was the one-line `TXT.txt` (verified against a
  pre-purge bundle: 1 file changed, 1 insertion), so removing that path left it empty and filter-repo
  pruned it. No other change was lost.
- **The tree is byte-for-byte unchanged.** HEAD's tree hash is `d2a5022…` before and after. Only
  history differs; no file content was rewritten.
- Verified three ways: no reachable blob contains the token, `TXT.txt` appears nowhere in any
  commit, and a full-history gitleaks scan is clean.
- Backup of the pre-purge history kept at `~/ilip-backup-pre-purge.bundle` (all refs).

Purging the token alone did **not** make the history scan pass. Eight further findings surfaced in
`945321c`, the initial M1 commit — the same test fixtures triaged in the previous entry, in the
versions that predate their inline `gitleaks:allow` markers. Annotations fix the present and cannot
reach backwards. These are pinned in a new `.gitleaksignore` by exact commit + file + rule + line,
which is the narrowest instrument available: a `paths` allowlist would blind the scanner to those
files permanently, and a `commits` allowlist would exempt the whole M1 codebase. A fingerprint stops
matching the moment the line moves, so it cannot silently widen.

Committing that ran the pre-commit gate, which **blocked the commit** on three failures — the
control working as intended. Two further causes, both fixed here:

- **A 217 MB copy of the old drive_d checkout had been nested inside the repo** as untracked
  `IND_LINK_CHECK/`, so the working-tree scan was reading a stale duplicate of every test file and
  reporting 9 findings. It was also one `git add -A` away from being committed — precisely how the
  PAT got in. Moved to `~/IND_LINK_CHECK_stale_copy_DELETE_ME` rather than deleted, for review.
- **gitleaks does not detect AWS access key IDs at all.** Recorded as an xfail in the previous
  commit; once Docker could mount `/tmp`, gitleaks became the engine for the planted-secret tests
  too and the gap turned into three real failures. Closed with an explicit
  `ilip-aws-access-key-id` rule rather than by weakening the assertions, and the xfail is now a
  plain passing test — it survived exactly one commit.

Also fixed: the first draft of `.gitleaksignore` quoted a postgres DSN verbatim in a comment and
tripped the rule it was documenting. It describes the fixture now instead.

Full-history scan after all steps: **0 findings, exit 0** — the CI `secret-scan` job would pass.
Fast gate: 166 passed, 1 xfailed (only the SR-SC-02 digest gap remains).

**Created**

- `.gitleaksignore`

**Updated**

- `.gitleaks.toml`
- `CHANGELOG.md`
- `tests/security/test_sr_sc_06_secret_scanning.py`

**Deleted**

- *(none in the working tree; `TXT.txt` removed from all history, and commit `ae870ef` pruned)*

---

## 2026-08-12 — Secret-scan false positives, and a gate testing the wrong engine

The project moved to `~/IND_LINK_CHECK`, off the NTFS drive. Docker can now bind-mount the working
tree, so `secret_scan.sh` reaches **gitleaks** instead of falling back to detect-secrets — and the
whole-tree scan reported 17 findings, all false positives. Every one is fixed at its cause rather
than allowlisted by path.

- **7 were `.pyc` files.** `scripts/secret_scan.sh` excluded `__pycache__` for detect-secrets but
  `.gitleaks.toml` did not, so gitleaks re-reported every test-file finding from its compiled copy.
  The two engines must not disagree about scope; they now don't.
- **5 came from one stray capture group.** `postgres(ql)?://` made gitleaks report `ql` as the
  matched secret, and gitleaks tests allowlist regexes *against the reported secret* — so the
  existing `CHANGE_ME` entry could never suppress a placeholder DSN. Now `(?:ql)?`.
- **`docker-compose.yml` was flagged for writing `${POSTGRES_PASSWORD}`** — the correct pattern.
  Allowlisted `${NAME}` interpolation, narrowly, so a literal `pa$$w0rd@host` is still caught.
- **The remaining fixtures got line-scoped `gitleaks:allow` markers**, not path allowlists.
  Allowlisting `tests/unit/test_config.py` wholesale would blind the scanner to a real credential
  pasted there later; `.gitleaks.toml` already argues against exactly that.

Verified by planting live-shaped credentials in `src/` and confirming the scan still fails — which
surfaced two things worth more than the false positives:

- **The planted-secret tests were never exercising gitleaks.** They plant under `tmp_path` (`/tmp`),
  which Docker will not mount, so they all fell through to detect-secrets while the repository scan
  and CI used gitleaks. The suite could be fully green without the real gate being asked anything.
  New `TestEnginesAgree` plants inside the repo, on a path Docker can mount, and calls gitleaks
  directly.
- **gitleaks v8.30.1 does not flag an AWS access key ID at all** — checked against the AWS
  documentation example key and a randomised one, with and without `aws_access_key_id =` context.
  Recorded as an xfail with remediation rather than papered over.

Also corrected: the GitHub-PAT regression fixture added earlier was 38 characters, not 36, so
gitleaks' `github-pat` rule would never have matched it. It passed only because detect-secrets
scores on entropy.

This commit also carries the previous entry's work, which was committed as `243220a` in the old
`/mnt/drive_d` checkout; that copy is now stale and should not be used.

Fast gate green: 165 passed, 2 xfailed. Not pushed — pushing is manual.

**Created**

- *(none)*

**Updated**

- `.gitignore`
- `.gitleaks.toml`
- `CHANGELOG.md`
- `scripts/secret_scan.sh`
- `tests/security/test_no_secrets_in_repo.py`
- `tests/security/test_sr_sc_06_secret_scanning.py`
- `tests/unit/test_api_health.py`
- `tests/unit/test_config.py`
- `tests/unit/test_logging.py`

**Deleted**

- `TXT.txt` (also removed in `243220a`; still present in history at `ae870ef`)

---

## 2026-08-12 — Incident: committed GitHub PAT, and the gate failures that let it through

A GitHub personal access token was committed as `TXT.txt` in `ae870ef` and pushed to `origin/main`
(private repository). The user was told to revoke it at source; the file is now untracked and moved
out of the tree. **The blob remains in history at `ae870ef` — purging was deliberately deferred.**

Investigating why SR-SC-06 did not stop it surfaced three defects, all fixed here. The ruleset was
never at fault: detect-secrets flags the token correctly as "GitHub Token".

1. `secret_scan.sh` chose the docker engine whenever `docker info` succeeded, but a reachable daemon
   is not a usable one — Docker Desktop refuses bind-mounts outside its file-sharing roots and exits
   125, which was passed through as the scan's exit code. Callers read that as neither clean nor
   found. Engines now return 2 for "could not run" and the script falls through to the next.
2. The working-tree scan covered `.env`, which holds real generated credentials by design and is
   gitignored. The scan failed for anyone who had run `make dev-env`. `.env` is now excluded, with
   paired tests asserting `.env.example` stays in scope and `.env` stays gitignored.
3. `test_dotenv_is_not_committed` asserted `.env` did not *exist* rather than was not *tracked*, so
   it fired on the ordinary setup path.

Fast gate green: 164 passed, 1 xfailed (was 160).

**Created**

- *(none)*

**Updated**

- `.gitignore`
- `.gitleaks.toml`
- `CHANGELOG.md`
- `scripts/secret_scan.sh`
- `tests/security/test_no_secrets_in_repo.py`
- `tests/security/test_sr_sc_06_secret_scanning.py`

**Deleted**

- `TXT.txt` (untracked and removed from the working tree; still present in history at `ae870ef`)

---

## 2026-08-12 — Milestone 1: Foundations & security rails

Spec approved with decisions D-01…D-08 recorded; Milestone 1 implemented in full. Fast gate green
(lint, types, 160 unit + security tests, secret scan, dependency-pin gate, image-pin gate). The
integration suite is written but unexecuted — the Docker daemon is unreachable for this user.
`SPEC.md` and `MILESTONES.md` were authored earlier in the same session and revised at M1 completion;
this is the repository's initial commit, so git records them as created.

**Created**

- `.env.example`
- `.github/workflows/ci.yml`
- `.gitignore`
- `.gitleaks.toml`
- `CHANGELOG.md`
- `MILESTONES.md`
- `Makefile`
- `README.md`
- `SPEC.md`
- `deploy/compose/docker-compose.yml`
- `deploy/images/api.Dockerfile`
- `prompt.txt.txt` (the governing project brief; predates the build, committed for the record)
- `pyproject.toml`
- `requirements/base.in`
- `requirements/base.txt`
- `requirements/dev.in`
- `requirements/dev.txt`
- `scripts/__init__.py`
- `scripts/check_images.py`
- `scripts/check_pinned.py`
- `scripts/detect_secrets_verdict.py`
- `scripts/gen_dev_env.py`
- `scripts/pin_images.sh`
- `scripts/pre-commit.sh`
- `scripts/secret_scan.sh`
- `src/ilip/__about__.py`
- `src/ilip/__init__.py`
- `src/ilip/api/__init__.py`
- `src/ilip/api/app.py`
- `src/ilip/api/middleware.py`
- `src/ilip/api/routes/__init__.py`
- `src/ilip/api/routes/health.py`
- `src/ilip/core/__init__.py`
- `src/ilip/core/config.py`
- `src/ilip/core/logging.py`
- `src/ilip/core/trace.py`
- `src/ilip/infra/__init__.py`
- `src/ilip/infra/health.py`
- `tests/__init__.py`
- `tests/conftest.py`
- `tests/integration/__init__.py`
- `tests/integration/conftest.py`
- `tests/integration/test_stage1_stack.py`
- `tests/security/__init__.py`
- `tests/security/test_no_secrets_in_repo.py`
- `tests/security/test_sr_sc_01_dependency_pinning.py`
- `tests/security/test_sr_sc_02_image_pinning.py`
- `tests/security/test_sr_sc_06_secret_scanning.py`
- `tests/unit/__init__.py`
- `tests/unit/test_api_health.py`
- `tests/unit/test_config.py`
- `tests/unit/test_dev_env_generator.py`
- `tests/unit/test_infra_health.py`
- `tests/unit/test_logging.py`
- `tests/unit/test_trace.py`

**Updated**

- *(none — initial commit)*

**Deleted**

- *(none)*
