# Tool plane execution log

Newest first. Every entry links the PR and the CI run it was verified by.
Earlier history (PR #1–#18) is in the git log; this log starts with the VM work.

## 2026-12-19 — the runner client never follows a redirect (follow-up to #43)

- **Finding (FACT, measured on Node 26.15.0).** `runnerClient` (`src/runner/client.ts`) called `fetch` with the default
  `redirect: 'follow'`. #43 checks the configured runner URL once, at start. A 307/308 from that origin went to any
  URL, plain `http://` to another host included. The execute body (tool input, isolation profile) was re-sent there,
  and that server's answer was taken as the runner's. undici drops the bearer token on a cross-origin redirect, so
  the answering server never proved it holds the runner token. The new test committed first shows 16/16 failing on
  main:
  - a forged execution result was accepted;
  - a forged kill-switch acknowledgement was accepted (an engage could be "confirmed" by a server that is not the runner);
  - a forged capability report and cancel confirmation were accepted.
- **Fix.** `redirect: 'error'` on all four calls (execute, cancel, kill switch, capabilities): the same rule as the
  Core identity client and the S3 evidence destination. A redirect is now a failed run (`runner unreachable`) or a
  thrown control call. It is never a success.
- **Tests.** `tests/runner-client-redirect.test.ts` (16): 301/302/307/308 × 4 calls; the redirect target must receive
  nothing. Existing client tests (`runner-control`, `runner-url-transport`, `runner-tiered`, `e2e`) are unchanged and green.
## 2026-12-19 — Node 26 everywhere: image, every CI job, types and engines; the gate refuses a mismatch

- **Finding (FACT, main `71adbab`).** Node 26 is the platform CI/runtime target, but the control-plane image
  shipped Node 22 (`node:22-bookworm-slim` build, `distroless/nodejs22-debian12` runtime) and four CI jobs
  (`typecheck, tests, doc gate`, both VM jobs, the S3 job) ran Node 22; only the separate `node26` job ran 26.15.0.
  The image therefore ran a Node major that the required checks did not test on. `engines` said `>=20` (never tested)
  and `@types/node` was on the 22 line.
- **Fix.**
  - `Dockerfile`: `node:26.15.0-trixie-slim@sha256:d1bc497d…` build, `gcr.io/distroless/nodejs26-debian13:nonroot@sha256:1999add5…`
    runtime (digests read from the registries on 2026-12-19; distroless publishes Node 26 only on Debian 13, so the
    build stage moves to trixie too).
  - `ci.yml`: every `setup-node` uses `26.15.0`. Job names are unchanged (required checks keep their names).
    New step in `container image`: the built image's `node --version` must have the CI major.
  - `scripts/check-dockerfile.mjs`: every stage must be a Node image with its major in the name, all stages share
    one major, and every `node-version` in `ci.yml` has that major. Mismatch fails the required job
    (`tests/check-dockerfile.test.ts`, mutation cases for each refusal).
  - `@types/node` `^26.6.12` (Dependabot policy: raise with `node-version`), `engines.node` `>=26`.
## 2026-12-19 — production runners bind loopback only (server side of #43)

- **Finding (FACT, main `71adbab`).** #43 made the production *client* refuse an `http://` runner URL to a
  non-loopback host. The *servers* (`src/runner/main.ts`, `src/runner/vm/main.ts`) still bound whatever
  `RUNNER_HOST` said in production (`0.0.0.0`, a LAN address), serving plain HTTP that takes
  `Authorization: Bearer <RUNNER_TOKEN>`. `docs/INFRA_REQUIREMENTS.md` §4 also described the VM runner "on a private
  address", which the #43 client already refuses over http. `RUNNER_PORT` was `Number(...)` without validation.
- **Fix.** `runnerListenAddress(env, defaultPort, production)` in `src/runner/http.ts`, used by both entry points before
  anything else is probed: default `127.0.0.1`. In production, a host outside 127.0.0.0/8, `::1` or `localhost` is
  refused at start. `RUNNER_PORT` must be an integer in 0..65535. Development is unchanged. The loopback test is now
  one function, `isLoopbackHost`, shared with `runnerUrlTransportGap`. Cross-host means https through a TLS
  terminator in front of the loopback bind (§4). mTLS is still an owner decision.
- **Tests.** `tests/runner-listen.test.ts` (22) was committed failing first. It covers the loopback/exposed table
  (`0.0.0.0`, `::`, LAN, `::ffff:127.0.0.1`, `127.0.0.1.evil.example`, empty), port validation, and both entry
  points' refusal. Mutation: with the production check disabled, 12 tests fail. `scripts/posture-smoke.mjs` adds
  two built-entry refusals (runner, VM runner).
## 2026-12-19 — Risk T-15 closed at CI level (evidence after PR #42 merged)

- PR #42 merged as `7ba6f90301fd24f476995974bce0c24230aae063`.
- The required job `vm isolation (KVM, Firecracker microVM)` passed on that merge commit,
  [run 50350479171](https://github.com/waslah-app/tools/actions/runs/50350479171/job/155326137932).
- It passed again on main `71adbab52a6373de6cfd51af5abb566f2a9a0694`,
  [run 50411333192](https://github.com/waslah-app/tools/actions/runs/50411333192/job/155538246787). The log shows
  "hostile tool with egress on: no direct vsock to the host proxy, no AF_ALG, and every other escape blocked" and
  `enforcement.seccomp` = `sha256:06c2f3dafafd3278fab741b76db58a8e602b4b57c5cc542a13351044d2c4d8e6`.
- **Evidence level: CI.** The KVM host is a GitHub-hosted runner (T-2). No production KVM host exists (T-4, BLOCKED),
  so `critical` tools still fail closed in any deployment.
- `RISK_REGISTER.md` T-15 → closed at CI level.
- **Flake found and fixed in the same PR (test only).** The first CI run of this PR failed the KVM job in
  `tests/runner-firecracker-results.test.ts` › "a process the VMM left behind outside its process group and session is
  killed with the run cgroup" ([run 50475354162](https://github.com/waslah-app/tools/actions/runs/50475354162)):
  `process.kill(pid, 0)` did not throw. `cgroup.kill` had killed the escapee, but it was still a zombie waiting for
  init to reap it, and `kill(pid, 0)` succeeds on a zombie. The test now waits up to 2 s for `ESRCH` or state `Z` in
  `/proc/<pid>/stat`. A process still running after 2 s fails as before. Production code is unchanged.
  Review round 22 (LOW): only `ENOENT`/`ESRCH` on the `/proc` read count as gone; any other error fails the test.
## 2026-12-19 — audit-durability tests no longer fsync thousands of filler entries (flaky Node 26 timeout)

- **Failure (FACT).** [Run 50461690402](https://github.com/waslah-app/tools/actions/runs/50461690402), attempt 1, job
  `node 26.15.0 compatibility`: `tests/audit-durability.test.ts:367` ("an engage beyond entry 1000 is re-applied even
  when the restart also sets aside a torn tail") hit the 5000 ms test timeout; the file took 16.9 s there and 8.3 s
  in the Node 22 job of the same run. Attempt 2 passed.
- **Root cause.** The test put 2500 filler entries after the state mark through `AuditLog.append()`, which opens,
  writes, **fsyncs** and closes the file per entry. 2500 fsyncs on a shared CI disk can take longer than 5 s; the
  run time depends on the disk, not on Node. The two sibling tests (1000 fillers each) have the same shape.
- **Fix (tests only).** `faultyFs()` gets `skipFsync` (filler only) and an `fsyncs` counter. The filler still goes
  through the real `append()` path (hash chain, write, rollback), just without one fsync each; their durability is
  not what these tests assert. The engage that follows runs with fsync on, and the tests now also assert that it
  was fsynced. No timeout raised, no assertion removed. `src/` is unchanged.
## 2026-12-19 — Review governance: four code owners on every path (owner directive §6.1)

- Measured before: `.github/CODEOWNERS` named only @xuuux-voox; ruleset already has `require_code_owner_review`,
  1 approval, `require_last_push_approval`, `dismiss_stale_reviews_on_push`, thread resolution, strict checks,
  no bypass actors. All four accounts are collaborators with `admin` (measured 2026-12-19).
- Change: `.github/CODEOWNERS` = `* @skyosv10-art @reeveero-tech @uxxxug @xuuux-voox`; policy in
  `docs/REVIEW_POLICY.md` (replaces the 2026-12-15 sole-reviewer policy). Rulesets unchanged.
- Verify after merge: `GET /repos/waslah-app/tools/codeowners/errors` empty; a PR stays REVIEW_REQUIRED until
  a code owner other than the author approves its current head.


## 2026-12-18 — T-15: the tool user inside the Firecracker guest gets the sandbox seccomp filter (PR #42)

- **Measured first (FACT).** Commit `966d2684` changed the tests only. `hostile.py` now also tries `socket(AF_VSOCK)`
  and `socket(AF_ALG)` and reports its `/proc/self/status`. The new KVM test runs it with egress on.
  Result in [run 50256169270](https://github.com/waslah-app/tools/actions/runs/50256169270), job `vm isolation`:
  - with egress on, `vsockHost`, a direct `connect((2, 1080))` to the host egress proxy, was **ALLOWED**. The
    reviewer's hypothesis held: the tool could bypass the guest relay. It still faced the same allowlist proxy.
  - without egress, `socket(AF_VSOCK)` was ALLOWED. `connect` failed only because no vsock device exists.
  - AF_ALG was already refused by the guest kernel.
- **Fix.**
  - `guest/rootfs/agent.py` `ToolSeccomp`: the host sends the bwrap profile in the job as `toolSeccomp`:
    the same `seccompProfile()` cBPF, `wasla-tools-default/v4`, which refuses AF_VSOCK/AF_ALG with EPERM.
  - The agent checks the program's digest and shape, and refuses a job without one.
  - It installs the filter in `demote()` after `setuid`, as the last step before exec:
    `PR_SET_NO_NEW_PRIVS`, then `PR_SET_SECCOMP`.
  - A failed install is `spawn-failed`, never an unfiltered run.
  - Right after exec, the agent reads `/proc/<tool pid>/status` and reports `Seccomp`, `Seccomp_filters` and `NoNewPrivs`.
  - The agent itself stays unfiltered, because it needs AF_VSOCK for the relay.
- **Host gate (`src/runner/vm/firecracker.ts`).** The run fails if:
  - the result carries no `toolSeccomp`;
  - its digest is not the one sent;
  - or the tool process was not observed with `Seccomp: 2`, `NoNewPrivs: 1` and at least one filter.

  What the guest observed is recorded in `facts.vm.toolSeccomp`.
- **Tests.**
  - The real agent code installs the filter on the CI host kernel, and the tool gets EPERM for AF_VSOCK/AF_ALG
    while AF_INET/AF_UNIX work. A mutation that skips `install()` fails this test.
  - Agent refusals: no filter, wrong digest, not whole cBPF.
  - Stand-in VMM: result with no filter, another digest, or unfiltered is rejected.
  - KVM: the hostile tool with and without egress must see EPERM for AF_VSOCK/AF_ALG and `Seccomp: 2`.
- **Guest re-pin.** The agent digest is in `guest/IMAGE.json`. The rootfs digest is learned from the reproducible CI build;
  see PR #42 for the run.
## 2026-12-18 — production refuses a runner URL that would send the runner token in clear text

- **Finding (audit, P2).** `CORE_URL` must be https in production (`src/server.ts`), but `RUNNER_URL`
  (control plane → runner) and `RUNNER_VM_URL` (runner → VM runner host) were not checked. `runnerClient`
  (`src/runner/client.ts`) sends `Authorization: Bearer <RUNNER_TOKEN>` on every call, so an `http://` URL to
  another host would put the token on the network in clear text. The runners themselves serve plain HTTP and
  bind 127.0.0.1 by default (`src/runner/main.ts`, `src/runner/vm/main.ts`), so the default deployment was not affected.
- **Fix.** `runnerUrlTransportGap(url)` in `src/runner/client.ts`: https is accepted; plain http only to a
  loopback host (127.0.0.0/8, `::1`, `localhost`); credentials in the URL and other schemes are refused.
  `createToolPlane` (production, no injected executor) and `runnerFromEnv` (production) refuse to start on a gap.
  Development is unchanged.
- **Tests.** `tests/runner-url-transport.test.ts` (18): accepted/refused URL table, including
  `127.0.0.1.evil.example` and `0.0.0.0`; both start refusals. Mutation-checked: with either refusal disabled,
  the matching test fails.
- **Open (owner decision, not taken here):** a cross-host runner needs a TLS terminator in front of the runner; this
  change only refuses the unsafe configuration.

## 2026-12-18 — Risk T-15 recorded: Firecracker guest tool user has no seccomp filter (follow-up to #39)

- **Why.** Reviewer condition on the #39 approval (`d479ca08`, merged as main `6ad4b09e`): record the guest gap
  as an open risk before the next tools PR, linked to #39.
- **Recorded as [`RISK_REGISTER.md`](RISK_REGISTER.md) T-15 (open).**
  - FACT: the seccomp profile is loaded only by the bwrap sandbox (`src/runner/sandbox.ts:132`).
  - FACT: inside the Firecracker guest the tool runs as an unprivileged user under `guest/rootfs/agent.py`
    (`setgid`/`setuid` at :309-310), which installs no seccomp filter.
  - FACT: `tests/fixtures/vm/hostile.py:50-51` tries AF_VSOCK to CID 2 (ports 1080, 22), but no KVM test runs it with egress on.
  - HYPOTHESIS: with egress on, the tool may reach the host egress proxy on vsock 2:1080 directly. UNVERIFIED.
- **Next.** A separate PR: guest-side filter (or AF_VSOCK drop) for the tool user, and a KVM test running the hostile
  tool with egress on. No code change in this entry.
## 2026-12-16 — Control-plane image definition (non-root, pinned, never pushed)

- Gap on `main` f3ca8d6: no image definition. A deployment would have had to write its own,
  with no guarantee of a non-root user, pinned bases or the production posture.
- Added `Dockerfile`: a build stage `node:22-bookworm-slim@sha256:bb1bfa8e…` running `npm ci` and
  `npm run build`, and a runtime stage `gcr.io/distroless/nodejs22-debian12:nonroot@sha256:13593b75…`
  with uid 65532, only `dist/` and `package.json` (root-owned), `NODE_ENV=production` and exec-form CMD.
  `.dockerignore` denies by default. The runners are deliberately not containerised.
- Gate: `scripts/check-dockerfile.mjs` refuses an unpinned base, a root, named or missing USER,
  ADD, secrets in ARG/ENV, curl/wget, `npm install`, privilege-adding RUN, RUN after the final USER,
  shell-form CMD, a non-production or missing NODE_ENV, and a build context that is not
  deny-by-default or re-includes `.env`/evidence/state. `tests/check-dockerfile.test.ts` (15) runs it
  in the required job on the repository file and on 13 mutations plus build-context cases.
- CI job `container image (build and run, never pushed)`: builds the image and checks uid
  65532:65532, `NODE_ENV=production`, `/app` = `dist,package.json`, `EACCES` when writing its own code,
  and refusal to start without the token and without Core. No registry login, no push. Making
  it a required check is a ruleset change for the owner.
- 2026-12-18: branch updated by merging main `6ad4b09e` (after #39). This entry stays on top because the PR lands after the entries below. No change to the image. The refusal step now asserts the evidence-store refusal that main checks first (`WASLA_EVIDENCE_STATE_DIR is not set`), then the Core refusal with `WASLA_EVIDENCE_STORE=off`.

## 2026-12-18 — seccomp v4: socket families filtered like Docker; the stated exception is withdrawn

- **Review (round 12, #39).** The exception in v3 ("`socket`/`socketpair` allowed for every family; the empty network
  namespace is the layer") was wrong for the two families that matter:
  - AF_ALG (38) is the kernel crypto API, not a network family. Docker blocks it against CVE-2026-31431.
  - AF_VSOCK (40) was not confined by network namespaces before Linux 7.0.

  The v3 test even asserted that AF_VSOCK was allowed.
- **Fix (`wasla-tools-default/v4`).**
  - `socket` is allowed only for families below 3 or in `SOCKET_FAMILIES_ALLOWED`, which is Docker's list at moby `9ee3204f`.
  - `socketpair` is allowed only for AF_UNIX (1) and AF_TIPC (30).
  - Anything else gets EPERM.
  - There is no remaining exception to Docker's capability-less profile on x86_64.
- **Tests.**
  - cBPF: every family 0..64 against the list; AF_ALG and AF_VSOCK refused; `socketpair` both ways; later rules intact (11 cBPF tests).
  - Kernel: python3 inside the real sandbox gets EPERM for AF_ALG and AF_VSOCK, while AF_UNIX and AF_INET still work. This is measured by CI.
- **Out of scope here, open:** the Firecracker guest. This profile is loaded only by the bwrap sandbox
  (`src/runner/sandbox.ts:132`). Inside the guest, the tool runs as an unprivileged user under `guest/rootfs/agent.py`,
  which loads no seccomp filter of its own. The KVM test's hostile tool (`tests/fixtures/vm/hostile.py:50-51`) tries
  `AF_VSOCK` to CID 2 on ports 1080 and 22, but in a run without egress, where no vsock device exists.
  - HYPOTHESIS (reviewer): with egress on, the tool can reach the host proxy on vsock 2:1080 directly,
    bypassing the guest relay. It would still face the same allowlist proxy. UNVERIFIED.
  - Next step, in a separate PR: run the hostile tool with egress on and record the result. If it can reach the
    proxy, the agent applies a filter (or drops AF_VSOCK) for the tool user.

## 2026-12-18 — seccomp v3: the Docker comparison is measured, and its one exception is stated

- **Review (round 11, #39).** The claim "every denial of Docker's default profile that exists on x86_64 is
  here" was false. The entry below even listed `personality` and the NUMA calls as not done, which
  contradicts that line. The claim is withdrawn.
- **Measured.** I compared moby/profiles `seccomp/default.json` @ `9ee3204f`, an allow-list, with linux
  `syscall_64.tbl`, taking the x86_64 names up to 467. Rules gated on capabilities or arguments don't count,
  because the sandbox runs `--cap-drop ALL`. 77 names are not allowed by Docker, and 19 of them were allowed
  here:
  - `get_mempolicy`, `mbind`, `set_mempolicy`, `set_mempolicy_home_node` (`CAP_SYS_NICE` in Docker);
  - `lsm_get_self_attr`, `lsm_set_self_attr`, `lsm_list_modules` (`CAP_SYS_ADMIN`);
  - `getpmsg`, `putpmsg`, `afs_syscall`, `tuxcall`, `security`, `vserver` (not implemented by Linux);
  - `uprobe` (336). It was added in a hole inside the reviewed range, so the closed tail above 467 didn't catch it;
  - `personality` (argument-filtered in Docker);
  - `clone` and `clone3`, already handled by their own rules;
  - `socket` and `socketpair` (address families filtered in Docker).
- **Fix (`wasla-tools-default/v3`; the digest in the evidence changes).**
  - The 14 names go into the table with EPERM.
  - `personality` is allowed only for Docker's five values (`PERSONALITY_ALLOWED`), and gets EPERM otherwise.
  - The unassigned block 337..423 gets ENOSYS.
  - **Stated exception, not replicated:** `socket` and `socketpair` are allowed for every family. The
    empty network namespace is the layer for that. This is written in the code header, in `docs/TOOL_PLANE.md`, and in a test that
    asserts AF_VSOCK is allowed, so the exception is visible rather than silent.
- **Tests** (`tests/runner-hardening.test.ts`, 8 → 10 cBPF tests):
  - the measured Docker list, embedded with its commit;
  - the five `personality` values against four refused values;
  - the 337..423 block and its neighbours.

  The 10 pass locally (`vitest -t "seccomp profile"`, node 20). The real sandbox runs node inside bwrap and is
  measured by this PR's CI. **Impact on interpreters** (does anything call the NUMA or `personality`
  values used by node or python?) is measured there, and is UNVERIFIED until it passes.

## 2026-12-16 — seccomp: closed tail for unreviewed syscalls, deny-list gaps filled

- Assessment of `main` f3ca8d6 (`src/runner/seccomp.ts`): the profile is a deny-list ending in
  "allow everything else". Two concrete gaps:
  1. any syscall number above the table (a syscall added by a newer host kernel) was allowed
     before anyone reviewed it;
  2. cross-process and mount-API syscalls added after the table were missing: `pidfd_getfd`
     (copy another process's fd), `process_madvise`, `migrate_pages` (siblings of the denied
     `process_vm_*` / `move_pages`), `quotactl_fd` (sibling of the denied `quotactl`), and
     `open_tree_attr`.
- Decision: keep a deny-list for the reviewed range rather than a full allow-list. The runner
  executes arbitrary interpreters whose syscall needs vary by libc/runtime version, so an
  allow-list breaks at run time in ways CI cannot cover. Close the open-ended part instead.
  Every x86_64 denial of Docker's default profile is in the table (asserted by a test).
- Fix: numbers above `LAST_REVIEWED_X86_64` (467, `open_tree_attr`, Linux 6.15) ⇒ ENOSYS (libc
  falls back), the five syscalls above ⇒ EPERM, profile renamed `wasla-tools-default/v2` (its
  digest in execution evidence changes accordingly).
- Not done (left allowed, documented): `personality` argument filtering and the NUMA policy
  calls (`mbind`, `set_mempolicy`, `get_mempolicy`), which Docker gates on capabilities. They
  only affect the caller's own process.
- Tests: `tests/runner-hardening.test.ts` (+2): closed tail (468…0x3fffffff ⇒ ENOSYS, the
  reviewed range unchanged) and the Docker/added denial list. Both fail on the previous profile.
  The kernel integration tests (real bwrap, node inside the sandbox) pass with v2.

## 2026-12-16 — Orchestrator plans and runs are bounded in memory

- Audit of `main` f3ca8d6: `Orchestrator.plans`, `runs` and the plan inputs/digests
  (`src/orchestrator.ts`) were `Map`s that only ever grew: every `POST /v1/plans` and every
  run stayed for the life of the process. Only the per-client rate limit slowed a control-token
  holder or a buggy client from exhausting memory.
- Fix: `OrchestratorDeps.limits` (defaults `DEFAULT_LIMITS`: 10 000 plans, 10 000 runs). At the
  bound the oldest plan without a running run, and the oldest ended run, is forgotten from
  memory. Its evidence and audit entries are untouched. If every plan has a running run, or every
  run is running, the new one is refused with `PLAN_LIMIT` / `RUN_LIMIT` (HTTP 503). The run route
  checks capacity before its write-ahead `run.requested` entry, so a refusal leaves no
  orphan entry. A forgotten plan's pending approval can no longer be consumed (`unknown plan`):
  fail closed.
- Tests: `tests/orchestrator-limits.test.ts` (5). All fail on the previous orchestrator.
  Mutations caught: evicting a plan in use, and evicting a running run.

## 2026-12-16 — Deployment posture is explicit; development is never the silent default

- Audit of `main` f3ca8d6: the control plane (`src/server.ts` entry point and the
  `createToolPlane` default), the runner (`src/runner/main.ts`) and the VM runner
  (`src/runner/vm/main.ts`) inferred production only from `NODE_ENV=production`
  (runners also `RUNNER_PRODUCTION=1`). A deployment that forgot the variable ran in the
  development posture: no Core requirement, no cgroup/egress requirement, no attested
  isolation. No error, no log line. Reproduced on the built `dist/`: `node dist/server.js`
  with only `TOOL_PLANE_TOKEN` started listening.
- Fix: `src/posture.ts`. `WASLA_TOOLS_ENV` is `production` or `development`. Unset with no
  production signal, `development` contradicted by `NODE_ENV=production` /
  `RUNNER_PRODUCTION=1`, or any other value ⇒ the entry point refuses to start. The legacy
  signals alone still mean production (the stricter reading). The `createToolPlane` default
  also honours `WASLA_TOOLS_ENV=production`.
- Tests: `tests/posture.test.ts` (4) and a case in `tests/runner-main.test.ts`. Tests that call
  the runner entry points without a posture now pass `WASLA_TOOLS_ENV=development` explicitly
  (same posture as before, now stated). `scripts/posture-smoke.mjs` (CI, after build) runs 7
  refusals on `dist/`; on the previous build 7/7 fail (the plane starts listening).
- After merging main `616b87fd`, the smoke's production case failed in CI on #37. The
  production entry point now builds the evidence store before the plane, so with nothing
  configured the first refusal is `WASLA_EVIDENCE_STATE_DIR is not set`, not the missing Core
  verifier. The smoke now has both cases: production with nothing set refuses on the evidence
  store, and production with `WASLA_EVIDENCE_STORE=off` (this smoke in CI only) refuses on the
  Core verifier. 8 refusals, 8/8 locally on the rebuilt `dist/`.

## 2026-12-16 — Egress filter recognises every IPv6 spelling of a non-public address

- Audit of `main`: `isNonPublicAddress` in `src/runner/egress.ts` unwrapped only the dotted
  `::ffff:a.b.c.d` form and looked only at the first IPv6 group. `::ffff:7f00:1` (loopback in
  hex), `::ffff:a9fe:a9fe` (metadata), `::127.0.0.1` (IPv4-compatible), `fec0::/10`,
  `2002::/16` (6to4), `2001::/23` (Teredo/ORCHID), `64:ff9b:1::/48`, `100::/64` were treated as
  public, so a hostile allowlisted name resolving to them would be dialled. Severity P3: the
  allowlist is still required and the VM tier has its own egress boundary.
- Fix: the address is expanded to eight groups (embedded dotted IPv4, `::`, zone id) and
  checked against the IANA special-purpose ranges; mapped addresses re-check the embedded IPv4;
  malformed input stays non-public (fail closed).
- Tests: `tests/runner-hardening.test.ts` adds 18 non-public and 5 public cases; it fails on
  the previous classifier.

## 2026-12-16 — Transition actor is the authenticated Core principal

- Audit of `main` f3ca8d6: `POST /v1/tools/:id/transition` took `actor` from the JSON body and
  checked it against `OPERATORS`. Anyone with the control token could write
  `"actor":"<an operator>"` and disable or remove a tool as that operator; the audit row then
  named the impersonated operator. Reproduced: the new test's forged request returned 200 and
  the tool was `removed`.
- Fix (`src/server.ts`): with Core configured (mandatory in production) the route needs the
  caller's Core session with `tools.approve`; the actor is its `principal_id`; a body `actor`
  that differs is refused `403 ACTOR_MISMATCH` and audited. Without Core (development) the body
  actor is still required as before. `OPERATORS` therefore lists principal ids.
- Tests: `tests/transition-actor.test.ts` (2): no session ⇒ 401, impersonation ⇒ 403, no
  `tools.approve` ⇒ 403, principal not in `OPERATORS` ⇒ 403, operator ⇒ 200 with history and
  audit naming the principal. Both fail on the previous handler.

## 2026-12-16 — Start-up recovery reads the whole audit tail

- Audit of `main` 31e24cac: recovery in `src/server.ts` read the entries after the state mark
  with `audit.list({ after: from, limit: 1000 })`, and `AuditLog.list` caps `limit` at 1000
  (`src/audit.ts`). Refused decisions do not write `state.json`, so 1000 of them between the
  mark and a kill-switch engage whose state write failed hid the engage: the plane restarted
  with the kill switch **released** (fail open). The outbox de-duplication had the same cap
  (from entry 0), so an outbox replay on a log longer than 1000 entries could append twice.
- Fix: recovery pages through every entry after the mark (`entriesAfter`).
- Tests: `tests/audit-durability.test.ts` — "an engage more than 1000 entries after the state
  mark is still re-applied on restart". Fails on `main` (restarted released), passes with the
  fix. The outbox de-duplication uses the same helper; no separate test.
- Review update 2026-12-16 (main f3ca8d6): recovery now reads the tail with `AuditLog.since(after)`
  (one slice, uncapped; `seq` is `index + 1` by the chain check) instead of a 1000-entry paging loop,
  and checks the tail is contiguous `after+1 … length` (no gap/overlap; a mismatch stops start-up).
  No cursor loop remains, so no infinite loop is possible. Tests added: outbox de-dup beyond entry
  1000; `since` boundaries 0/1/999/1000/1001/2000/2001 (and negative/fractional `after`); engage
  beyond entry 2500 plus a torn tail on the same restart, then a second restart recovers nothing;
  100 000-entry tail found in bounded time (local ~7.6 s for the whole test incl. writing the log;
  the earlier paging loop ~12.7 s). With `main`'s `src/server.ts` the four recovery tests fail.

## 2026-12-16 — Evidence store wired into the plane (directive §9.5)

- Change: `src/evidence-store/replicator.ts` and `server.ts` wiring: background
  replication of the evidence ledger and the audit chain, anchor check against the
  WORM copy, `GET /v1/evidence-store/health`, production requires the store unless
  `WASLA_EVIDENCE_STORE=off`. Store fixes: torn journal tail set aside, failed append
  rolled back, `audit()` survives a throwing read, single-flight `retryPending()`,
  unique spool temp names.
- Tests: `tests/evidence-replication.test.ts` (20) and one end-to-end test in
  `tests/evidence-store-s3.test.ts`, run locally against Versity Gateway v1.12.0
  (release binary, not the pinned image) — 14 passed. Production provider: Unverified.

## 2026-12-16 — Evidence storage to two independent destinations (directive §12)

- Change: new `src/evidence-store/` — one `EvidenceDestination` interface (no delete),
  a WASLA-host filesystem adapter, an S3 Object Lock (WORM) adapter written against
  the S3 API (SigV4, no SDK), and `DualEvidenceStore` that writes both in parallel and
  reports each destination separately (`complete` only when both acknowledged).
  Retention is configuration with no default (`EVIDENCE_STORAGE.md` §5).
- Tests: `tests/evidence-store.test.ts` (42, always run) and
  `tests/evidence-store-s3.test.ts` (13) against a real S3-compatible server with
  Object Lock (Versity Gateway v1.12.0, pinned by digest, loopback, random credentials),
  new CI job `evidence store (S3 Object Lock, local gateway)` with `WASLA_REQUIRE_S3=1`.
- Not done: wiring into `server.ts`; provider bucket, writer credential, host user and
  retention values are owner actions. MinIO was not obtainable here (Docker Hub and
  quay.io pulls refused, dl.min.io answers 410), so the real-server tests use Versity
  Gateway. New risks T-13, T-14.

## 2026-12-16 — Production posture fails closed: durable state, dispatch preflight, pipeline-only machine evidence

- Audit of `main` f3ca8d6 (`src/server.ts`):
  - Production started without `STATE_DIR` (only Core verifier and tool-access were required):
    audit log, ledger and kill switch in memory; a restart came up with the kill switch released.
  - The runner's isolation was checked only after a tool ran (`src/orchestrator.ts` `enforcementGaps`
    on the result). A production plane pointed at a non-production runner (e.g.
    `RUNNER_ALLOW_UNISOLATED=1` without `NODE_ENV=production`) dispatched the tool to the host; the
    run was then marked failed, but the tool's effects had happened.
  - Machine evidence (`scan`, `install`, `healthcheck`, …) was accepted from the admin token as well
    as the pipeline token (`role !== 'evidence' && role !== 'admin'`), so the token that promotes a
    tool could also attest its scan. And the entry point never read `EVIDENCE_TOKEN` /
    `EVIDENCE_ISSUERS`, which `docs/INGESTION_RUNBOOK.md` documents (the runbook path did not work;
    fail closed). The runbook's healthcheck `curl` had no `authorization` header.
- Fix: production refuses to start without `STATE_DIR` and without an executor that reports
  capabilities; `preflightExecutor` asks the runner before each dispatch and refuses
  (`refused before dispatch: …`) unless `production: true`, runner kill switch released, tier runs
  with the required boundary (`productionDispatchGap`); capabilities also report a non-production
  runner as non-executable. Machine evidence only with the pipeline token;
  `evidencePipelineFromEnv` wires `EVIDENCE_TOKEN`/`EVIDENCE_ISSUERS` (both or neither; token not
  equal to `TOOL_PLANE_TOKEN`/`RUNNER_TOKEN`); `evidenceToken === adminToken` refused.
- Tests: `tests/production-fail-closed.test.ts` (12) and `tests/server.test.ts` (admin token
  refused for every machine kind). Mutations: removing the preflight fails 4 tests; removing the
  `STATE_DIR` check fails 1; re-allowing the admin token fails 2; dropping the posture check fails 1.
  Existing tests changed for the new requirement (not weakened): two production fixtures in
  `tests/control-plane.test.ts` now pass a `stateDir` and mark the fake runner `production: true`;
  the unnamed-issuer test in `tests/server.test.ts` posts with the pipeline token (it tests the
  issuer check, which the admin token no longer reaches).
- 2026-12-17, merged with `main` c34d5c7 (#33, evidence store): production now needs both `STATE_DIR` (this
  change) and the evidence store or `WASLA_EVIDENCE_STORE=off` (#33). `createToolPlane` keeps both checks, STATE_DIR
  first. Tests that start production with a state dir also opt out of the evidence store, and
  `tests/evidence-replication.test.ts` passes a state dir and a capability-reporting executor so it still reaches the
  evidence-store refusal it asserts.

## 2026-12-16 — Risk register ids are unique and gated

- Audit of `main` 31e24cac: `docs/RISK_REGISTER.md` had two `T-5` rows (line 6, guest memory
  livelock, closed; line 10, `mksquashfs` reproducibility, open), both added by PR #20
  (c905022). "T-5 closed" was ambiguous.
- Fix: the `mksquashfs` row is renumbered `T-12` with a note of its former id; content
  unchanged. `scripts/check-docs.mjs` now fails on a duplicate or malformed risk id, a row
  without 6 columns, or a row with no owner/status.
- Tests: `tests/check-docs.test.ts` (3) runs the gate on a copy of the docs: passes the
  repository register, refuses a duplicated id, a missing status and a malformed id. The
  gate on the unfixed register fails with `duplicate risk id T-5 (first at line 6)`.
- Review 2026-12-16 (main beb703cc): the gate only looked at rows starting with `T-`, so a
  row with any other id (`X-9`, empty) was skipped instead of refused. Every table body row
  is now checked; test case added (fails with the earlier gate).

## 2026-12-16 — Malformed request target no longer kills the plane or the runner

- Audit of `main` 31e24cac: `src/server.ts` built `new URL(req.url ?? '/', 'http://localhost')`
  before its `try`, and `src/runner/http.ts` called `decodeURIComponent` on the cancel path
  unguarded. Both handlers are `async`, so the throw became an unhandled rejection and Node
  terminated the process. Reproduced: one unauthenticated `GET http://a:99999/ HTTP/1.1`
  stopped the control plane (`TypeError: Invalid URL`, `ERR_INVALID_URL`); one authenticated
  `POST /v1/runs/%E0%A4%A/cancel` stopped the runner and every run on it (`URIError`).
- Fix: both parse steps answer 400 instead of throwing.
- Tests: `tests/http-malformed-target.test.ts` (2) sends the raw requests, asserts a 400, a
  following `/healthz` 200 and no unhandled rejection. Mutation: reverting either source
  change makes its test fail (request unanswered).
- Review 2026-12-16 (main beb703cc), added to this PR: the runner handler had no catch at all,
  and `readJson` returns `null` for the body `null`; `POST /v1/execute` and
  `POST /v1/kill-switch` then read `.toolId` / `.engaged` off `null` and the runner process
  exited (reproduced with the built `dist/runner/http.js`, Node 20.20.2). Fix: a non-object
  JSON body is a 400, and both servers wrap their async handler so anything that still
  escapes is answered 500 (or the one connection is dropped) instead of killing the process.
  Tests: two more cases (runner: `null`/`[]`/`1`/`"x"` on both routes; plane: `null` on five
  POST routes). Mutation: reverting `src/runner/http.ts` fails the runner case.

## 2026-12-15 — Evidence hash v2 binds the record id (F-18, partial)

- Audit of `main` d79e6b3f: `src/evidence.ts` hashed `canonical(body) ‖ prevHash` with a body
  that omitted `id`, while the class comment claimed any edit was detectable. Swapping the ids
  of two records passed `verify()` (pinned as a v1 regression test).
- Fix: `hashVersion: 2` on every new record; v2 = `sha256("wasla-evidence-v2\n" ‖
  canonical({id, ...body}) ‖ prevHash)`. Compatible migration: an existing v1 chain still
  restores and new records continue it as v2; a v1 record after a v2 record, a stripped
  version and an unknown version are refused. No rewrite of stored chains.
- Tests: `tests/evidence-chain-v2.test.ts` (12): id swap, single id rename, field edit,
  reorder, downgrade, unknown version, migration, documented formula, and a test that pins
  what is **still not** detected (a full consistent rewrite). Mutation: removing the id from
  the v2 hash fails 3 tests. Local (Node 26.15.0): 334 passed, 73 skipped; 3 files fail on
  this host exactly as on `main` (RLIMIT_DATA / namespaces in the audit sandbox).
- Still open: T-8 / F-18 need an anchor of the chain head off the host or an HMAC key held
  off the host. Owner decision; no provider chosen, no key on the host.

## 2026-12-16 — CI runs on Merge Queue refs (`merge_group`)

- Change: `.github/workflows/ci.yml` gains `on: merge_group`. Nothing else changes: no job,
  step, pin or required-check name.
- Reason: handover §12 adds Merge Queue to all five repositories. A queued PR waits for
  the ruleset's three required checks (`typecheck, tests, doc gate`,
  `vm contract and refusal (no KVM host)`, `vm isolation (KVM, Firecracker microVM)`) on
  the queue's `gh-readonly-queue/main/*` ref. A workflow without `merge_group` never
  reports them there.
- Read before the change: no job has an `if:` and no step reads `github.event.*`,
  `github.head_ref` or `github.base_ref`. `concurrency` keys on `github.ref`, which is
  unique per queue entry. So every job behaves the same on a queue ref as on a PR.
- Not done here: enabling the queue is a ruleset change (a `merge_queue` rule on
  `Main protection (Tool Plane)`), and it follows only after this merges. Until then
  `merge_group` never fires and the PR path is unchanged.

## 2026-12-15 — Core pin d329b7d → ebfad78 (retires Core registry waiver)

- `schemas/PIN.json` `commit` moved from `d329b7d7` to Core main `ebfad787`, and
  `source`/`introducedBy` now name `waslah-app/core` (the old `uxxxug/wasla-core` name
  only redirects). Historic run links below are left as recorded.
- Reason: Core's cross-repository registry check reported this pin behind
  `POST /v1/tools/access/check`, carried by a pin waiver in `contracts/registry.json`
  that expires 2026-12-27.
- Re-reviewed on `ebfad787` (YAML parse of `contracts/openapi/core-v1.yaml`, not grep):
  `AuthenticatedPrincipal`, `Role`, `Permission` and `GET /v1/sessions/current` are
  identical to `d329b7d`; `POST /v1/tools/access/check` request (`permission` required,
  `organization_id`), response (`allowed`, `principal_id`, `permission` required) and
  `ToolPermission` (`tools.execute`, `tools.approve`) match `consumesToolAccess`.
  Vendored `contracts/tools/*.schema.json` are byte-identical (sha256 unchanged).
- Local: Node 26.15.0, `tsc --noEmit` clean, `vitest run` 322 passed / 0 failed /
  73 skipped (namespace, cgroup and KVM suites; no `/dev/kvm` in the audit sandbox),
  `check:docs` passed. CI verdict on this PR.
- Follow-up in Core: remove the `wasla-tools` pin waiver once this merges.

## 2026-12-15 — Review governance: `@xuuux-voox` is the sole code owner

- Fact: `main` had no `CODEOWNERS` in `/`, `.github/` or `docs/`, so the ruleset's
  `require_code_owner_review` had nothing to enforce and any collaborator's approval counted.
- Change: `.github/CODEOWNERS` with the single rule `* @xuuux-voox` (owner directive
  2026-12-15 §3/§11). No ruleset change. Limit: admin collaborators can still edit rulesets;
  reducing permissions is an owner decision.
- Verify after merge: `GET /repos/waslah-app/tools/codeowners/errors` is empty.

## 2026-12-13 — Approval ⇄ inputs binding and write-ahead audit (on PR #22)

- Review of PR #22 head 53132d4: `ApprovalRecord.inputsDigest` was stored but never
  compared (`ApprovalCheck` had no digest); the orchestrator kept the caller's input
  references; consumption mutated the approval before its audit entry; approve/deny,
  kill-switch release, tool register/transition and evidence posts changed state before
  the audit append; `finishAudit` failures went to stderr only.
- Fix: frozen JSON deep copy of plan + inputs, digest recomputed before every gated
  attempt and compared in `ApprovalStore.evaluate()`; approvals do not cover runs that
  started before the decision; look-alike plans refused. Write-ahead commit for every
  durable change, rollback of failed appends, torn-tail recovery, `audit.seq` in
  `state.json` reconciled on start, audit outbox, degraded mode.
- Tests: `tests/approval-binding.test.ts` (16), `tests/audit-durability.test.ts` (16,
  fault injection at the audit fs boundary and the snapshot write). Local: 356 passed,
  38 skipped (KVM / cgroup delegation), 1 host-specific failure that also fails on
  `main` (seccomp clone3 test, gVisor-like sandbox kernel). CI: see the PR.

## 2026-12-13 — Control plane around isolated execution (control-plane PR)

- Audit of `main` b5e5944: approvals were never wired (`server.ts` passed no
  `approvals`, so every `high`/`critical` tool was refused); the orchestrator asked
  for approval only for the primary tool, so a fallback that needed approval would
  have run on the primary's (latent — unreachable while nothing was approved);
  no kill switch, cancel or capability endpoints; registry and run decisions were
  recorded only as evidence, not in an append-only control audit.
- Added: hash-chained audit log (`src/audit.ts`), kill switch and approval store
  (`src/control.ts`), `tools.execute`/`tools.approve` decided by Core
  (`POST /v1/tools/access/check`, wasla-core PR #130, ADR 0033), runner
  `/v1/runs/:id/cancel`, `/v1/kill-switch` (latch, 423, VM `killAll`) and
  `/v1/capabilities`, per-candidate approval in the orchestrator.
- Falsification: disabling self-approval refusal, the audit `prevHash` check, the
  runner 423 latch, the "no approval mechanism ⇒ refuse" default, per-candidate
  approval and the production requirement for Core tool permissions each fails
  at least one test.
- Not done here: Core ingestion of audit entries (no Core endpoint — BLOCKED),
  jailer (next PR, KVM-gated), quorum approvals (owner decision).

## 2026-12-13 — Guest pids.max proven, teardown failure proven (PR #21)

- Re-audit of `main` c9050226 / [run 49042154534](https://github.com/uxxxug/wasla-tools/actions/runs/49042154534):
  the memory test passes legitimately: the guest memcg `memory.events` `oom_kill`
  stops a 400 MiB tool in a 256 MiB guest in ~3 s, well before either deadline;
  no skip or weakened assertion.
- Finding (real KVM, [run 49050207903](https://github.com/uxxxug/wasla-tools/actions/runs/49050207903)):
  the fork bomb reported guest `pids.events` `max` = 0. The agent set `RLIMIT_NPROC`
  equal to `pids.max`; the kernel checks the rlimit first, so the bomb was held by the
  rlimit and the cgroup limit was never exercised. Fix: `RLIMIT_NPROC` = `pids.max` + 8
  (per-uid backstop), so `pids.max` is the limit; the fork-bomb and process-cap KVM
  tests now require guest-counted `pids.max` refusals. Guest agent and rootfs re-pinned
  (rootfs `sha256:89cb3e7f…`, rebuilt reproducibly in CI).
- New stand-in-VMM tests with a real run cgroup (own subtree; required under
  `WASLA_REQUIRE_KVM=1`): a process left behind in its own session is killed with the
  run cgroup; a run cgroup the host cannot remove (EBUSY) fails the run with no result
  and no attestation. The VMM-crash stand-in test gets a 20 s harness budget (2–5 s on
  node 26, over vitest's 5 s default; it asserts nothing about time).
- Green: [run 49050666249](https://github.com/uxxxug/wasla-tools/actions/runs/49050666249)
  (KVM job 73/73, none skipped; probe VERIFIED on the new image).
- Known limit: without a cgroup delegation (non-production only; production refuses
  it) a process that escapes the VMM's process group is not tracked.

## 2026-12-12 — Real Firecracker microVM isolation (PR #20)

- Feasibility first: a temporary branch `probe/kvm-firecracker` (not merged, deleted
  after this batch) showed GitHub-hosted `ubuntu-24.04` exposes `/dev/kvm` and boots
  Firecracker v1.18.0 with guest kernel 6.1.188 in ~1.3 s
  ([run 49000637313](https://github.com/uxxxug/wasla-tools/actions/runs/49000637313)).
- Implemented `src/runner/vm/firecracker.ts` (real backend), `guest-protocol.ts`,
  `main.ts` (VM runner), `guest/` (pinned, reproducible image), attestation of guest
  kernel boot id and VM resources, CI job `vm isolation (KVM, Firecracker microVM)`.
- First CI run learned the reproducible rootfs digest
  ([run 49002196924](https://github.com/uxxxug/wasla-tools/actions/runs/49002196924)),
  pinned in `guest/IMAGE.json`; the next run booted real VMs and passed most KVM tests,
  surfacing three test-side issues (kernel release string `6.1.188+`, default 5 s test
  timeout, read-only copy in the tamper test) that were fixed
  ([run 49002360961](https://github.com/uxxxug/wasla-tools/actions/runs/49002360961)).
- Memory containment failed on real KVM
  ([run 49002977552](https://github.com/uxxxug/wasla-tools/actions/runs/49002977552),
  job `vm isolation`): 400 MiB in a 256 MiB guest hit the 60 s deadline. Cause: no
  swap and the tool sharing the guest's root cgroup with the agent, so the guest
  livelocked evicting squashfs-backed pages; the guest's own deadline never fired. Fix:
  tool in an in-guest cgroup v2 leaf with `memory.max` below guest RAM, limits read
  back and attested; the OOM kill now stops the tool in ~2 s
  ([run 49041185696](https://github.com/uxxxug/wasla-tools/actions/runs/49041185696)).
- Added real-KVM tests: CPU overrun, fork bomb, hostile tool (devices, cgroup limits,
  agent, root, vsock, network, mounts, environment), VMM crash (SIGSEGV, SIGKILL); and
  no-KVM tests that drive the real post-run path with a stand-in VMM (replayed,
  unbound, unconfined, OOM, NIC, crash, no result).
- Review finding: the VMM ran in the host's namespaces; it now runs in a rootless
  bwrap jail (required in production, observed per run).
- Result: see PR #20 for the final green run and merge commit.

## 2026-12-12 — VM control-plane contract (PR #19)

- VM request/lifecycle/attestation contracts and an honest refusing Firecracker
  skeleton; main CI [run 48998179166](https://github.com/uxxxug/wasla-tools/actions/runs/48998179166).
