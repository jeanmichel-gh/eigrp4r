# CLAUDE.md

A guide for AI agents working on eigrp4r. Read it before changing
anything.

## What this is

eigrp4r is EIGRP in Ruby (RFC 7868), for routing labs and protocol
tests, in the same way bgp4r scripts BGP peers and bfd4r BFD. Its
runtime needs only Ruby and its default gems.

Programs will be built on the library:

| Program | What it is |
| --- | --- |
| `eigrp4rd` | the router: neighbors, the reliable transport, DUAL, routes in the kernel |
| `eigrp4r-sim` | an injector and fault source, over HTTP |
| `eigrp4r-cli` | `eigrp4rd`'s client, over its socket |
| `eigrp4r capture` | EIGRP for routescope's packet pane |

It is one of the owner's routing repositories, with bgp4r, ospfv2, isis,
vtep4r, bfd4r and datalink-socket. routescope, the web console for their
labs, will read `eigrp4rd`. FRR's `eigrpd` is the interop check.

The design is routescope's `docs/design/eigrp.md`, approved 2026-12-09.
It is built to routescope's `docs/design/protocol-conventions.md`, the
one way to build a protocol across the repositories. When this file does
not say, do what those say, then what bfd4r and bgp4r do.

## Branches

The first version is built on a long-lived branch, `develop-eigrp`, not
on `master`: the owner's decision, 2026-12-14, an experiment begun with
rip4r. The branch has its protocol's name so it cannot be taken for
another repository's or another protocol's.

- **The same rules as every protocol repository; only the merge target
  differs** (the owner, 2026-12-14: "same testing and commit
  requirements as all the other protocols, the only difference is that
  we commit / merge into a development branch"). Each topic is a
  `claude/<short-topic>` branch and a pull request, one commit per
  topic with its tests and documents, the full suite and CI green
  before it is merged, a fix with a test that failed before it,
  `protocol-conventions.md` and the interop stages below.
- **Topic work** is on `claude/<short-topic>`, cut from `develop-eigrp`,
  with a pull request into `develop-eigrp`. Merge it with a merge
  commit, never squash, so each topic's commits stay.
- **Nothing is pushed to `master` or `develop-eigrp` directly.**
- **`develop-eigrp` is rebased onto `master` often**, so the two do not
  drift apart, keeping each topic's merge commit:

  ```sh
  git fetch origin
  git switch develop-eigrp && git reset --hard origin/develop-eigrp
  git rebase --rebase-merges origin/master
  git push --force-with-lease origin develop-eigrp
  ```

  Then each open `claude/` branch is rebased onto the new
  `develop-eigrp` (`git rebase --onto origin/develop-eigrp OLD_BASE`) and
  pushed with `--force-with-lease`. Turn on `git config rerere.enabled
  true` once, so a conflict solved in one rebase is solved again by
  itself.
- **When the first version is finished**, `develop-eigrp` is merged into
  `master` with a merge commit, by a pull request.
- **Branch protection**, as routescope's `docs/design/develop-branch.md`
  rule 7 (set 2026-12-14): on both branches the four `ruby 3.2` to `ruby
  4.0` checks and `interop (root, FRR)` are required, changes come by
  pull request with no review
  required, and neither branch can be deleted. The repository merges
  with merge commits only. `master` refuses a force push, admins
  included. `develop-eigrp` allows one, for the rebase above and only
  that; its protection does not bind admins, since the rebased commits
  have no checks yet when they are pushed.
- **CI** runs on every pull request, into `develop-eigrp` or `master`,
  and on pushes to both.
- **routescope waits for `master`.** Its required CI pins every
  repository at a commit reachable from that repository's `master`
  (routescope `docs/ci.md`), so eigrp.md's step 8, the integration, and
  the labs of step 9 come after the merge into `master`.

## Layout

```
eigrp4r.rb          the entry point: requires the whole library
eigrp/version.rb    the version, read by the gemspec
eigrp/codec.rb      EIGRP::Codec: what the codec classes share; fields,
                    flags, addresses, the destination encoding of 6.8.4
                    and the checksum of 6.5
eigrp/packet.rb     EIGRP::Packet: the header of RFC 7868 6.5 and its TLVs
eigrp/tlv.rb        EIGRP::TLV: the registry of types, Base and Unknown
eigrp/tlv/generic.rb  the generic TLVs of 6.7: Parameter, Authentication,
                    Sequence, SoftwareVersion, MulticastSequence, TidList
eigrp/tlv/route.rb  the route TLVs: classic (6.8), community, and
                    multiprotocol with the wide metric (6.9)
eigrp/validation.rb EIGRP::Validation: the receive rules and the receive
                    policies
eigrp/auth.rb       EIGRP::Auth: MD5 and HMAC-SHA-256 digests, FRR's,
                    signed and checked (docs/authentication.md)
eigrp/fault.rb      EIGRP::Fault: the catalog of crafted packets, one per
                    finding (docs/faults.md)
eigrp/behaviour.rb  EIGRP::Behaviour: a Router whose script misbehaves over
                    time, the eight of docs/faults.md
eigrp/neighbor.rb   EIGRP::Neighbor: one neighbor's state, hold timer,
                    retransmission queue, SRTT and RTO, CR-Mode (5.2, 5.3)
eigrp/transport.rb  EIGRP::Transport: neighbor discovery, the INIT
                    exchange and the reliable transport of 5.2 and 5.3
eigrp/metric.rb     EIGRP::Metric: the classic metric of 5.6.1
eigrp/dual.rb       EIGRP::Dual: the topology table, the FSM of 3.5 and
                    the active time of 4.4.1
eigrp/router.rb     EIGRP::Router: Transport and Dual wired together, and
                    what would be in the kernel
eigrp/daemon/       eigrp4rd: config.rb (its file), core.rb (the daemon on
                    a clock, without sockets), io.rb (a raw socket per
                    interface), runner.rb (the loop), api.rb, events.rb,
                    server.rb (the program), client.rb and cli.rb
                    (eigrp4r-cli); as ldp4r's ldp/daemon/; kernel.rb
                    and netlink.rb (routes with protocol 192, the IPv4
                    half of ospfv2's Fib::Netlink); candidate.rb and
                    set_lines.rb (config.*, bgp4rd's shapes and grammar)
eigrp/sim/          eigrp4r-sim, the injector (docs/sim.md): config.rb (its
                    file), injector.rb (a Behaviour per interface, sends
                    and faults, on a clock, without sockets), http.rb
                    (bfd4r-sim's), server.rb (the program, on eigrp4rd's
                    Runner and Io)
eigrp/logging.rb    the daemon's log lines, from ldp4r
exe/                eigrp4rd, eigrp4r-cli, eigrp4r-sim, and eigrp4r (its
                    command capture)
eigrp/capture.rb,   eigrp4r capture: tcpdump into a pcap reader, frames
eigrp/capture/      dissected down to Packet#to_capture, JSON lines for
                    routescope's packet pane; bfd4r-capture's, on IP
                    protocol 88 (docs/capture.md). TLV#to_capture's value
                    fields are in eigrp/tlv/capture.rb
eigrp/runtime/      clock.rb and scheduler.rb, copied from bfd4r (from
                    isis): protocol time, real or manual
test/unit/          the unit tier: one test file per source file
test/unit/docs/     tests that hold docs/ to the code
test/functional/    the functional tier, one process on a manual clock:
                    faults_test.rb, each Fault sent to our Router under
                    each policy; behaviours_test.rb, each Behaviour
                    beside our Router on test/support/wire.rb;
                    property_test.rb, DUAL on 300 random topologies;
                    sim_test.rb, eigrp4r-sim against eigrp4rd's Core
                    on test/support/sim_bench.rb
test/interop/       root, FRR natively in network namespaces: lab.rb,
                    speaker.rb (our Transport on a raw socket) and the
                    wire check, frr_test.rb; pair.rb, two namespaces
                    for eigrp4rd: daemon_test.rb, two eigrp4rd,
                    kernel_test.rb, their routes beside others', and
                    config_test.rb, config.* and SIGHUP; capture_test.rb,
                    eigrp4r capture live, with tcpdump; sim_pair.rb,
                    Pair with eigrp4r-sim in b: sim_test.rb, eigrp4r-sim
                    against eigrp4rd, and fault_matrix_test.rb, every
                    fault and behaviour against eigrp4rd;
                    fault_matrix_frr_test.rb, the same against FRR's
                    eigrpd (step 10); each saves its column in
                    docs/fault-matrix.json and renders
                    docs/fault-matrix.md (fault_matrix.rb); net.rb, any
                    number of namespaces, each eigrp4rd, FRR (natively or
                    in EIGRP4R_FRR_IMAGE's container) or the speaker:
                    eigrp4rd_frr_test.rb, step 4's wire and mixed-vendor
                    gates; auth_test.rb, authentication between two
                    eigrp4rd and against FRR; and frr_readings.rb, what FRR does where it
                    parts from RFC 7868, run by hand
test/support/       pcap.rb, which reads the fixtures and writes a pcap
                    for tcpdump; wire.rb, routers (Transport, Router or
                    Behaviour) on segments on one manual clock;
                    core_pair.rb, two eigrp4rd Cores on one link;
                    sim_bench.rb, eigrp4rd's Core and eigrp4r-sim's
                    Injector on one link;
                    fake_netlink.rb, the
                    kernel's table in memory
test/fixtures/      captures of FRR's eigrpd, below
docs/               building-objects.md, transport.md, dual.md, interop.md,
                    eigrp4rd.md, authentication.md
Dockerfile          the images routescope builds: eigrp4r (eigrp4rd,
                    eigrp4r-cli, eigrp4r-sim), eigrp4r-capture (the capture
                    target), and a test target that runs the unit tier
```

## Conventions

- **The codec follows bgp4r's and ospfv2's practices, in code and in
  tests** (the owner, 2026-12-14: "all parsing encoding (aka codec)
  needs to follow bgp4r ospf4r etc ... practices for code, tests ( unit,
  fonctional, interop ... )"). That is routescope's
  `docs/design/protocol-conventions.md`:
  - every class is built four ways and has `encode`, `parse`, `to_hash`,
    `to_s` and `to_shex`, and no `to_json`;
  - `validation.rb` holds the receive rules and the receive policies;
  - the tests come in the same tiers, named the same: `test/unit`,
    `test/functional`, `test/interop` against FRR in network
    namespaces, and `test/lab`;
  - a wire check against FRR's `eigrpd` is in `test/interop` and
    required in CI from the start, not only once the daemon is built.

  `test/unit/to_hash_catalog_test.rb` holds every codec class to the
  first point.
- **Building and encoding are never validated, and that is a feature.**
  This library is for negative testing. It must put on the wire any
  version, opcode, flag, sequence, checksum, length or TLV, so a real
  EIGRP can be watched handling them. Never add a check to a
  constructor, to `encode` or to `to_hash` that refuses something merely
  invalid.
  - Validation lives in one place, `eigrp/validation.rb`, and runs only
    on what was received. Each finding has its name, its action and its
    RFC section.
  - A constructor may refuse only what it cannot represent at all, such
    as an AS over 65,535, since the alternative is silently sending
    another value.
  - A length the codec works out must fit its field, or it raises.
    An explicit `length:` is sent as given (as ldp4r; `Codec.computed`).
    So are `auth_length:`, `tid_length:`, `community_length:` and
    `offset:`.
- **Keep what you cannot read, and write it back.** A packet read from
  the wire keeps its checksum as it came, a TLV no class reads, or whose
  value does not fit its class, as `TLV::Unknown`, and the octets after
  the last whole TLV as its trailer. `encode` gives back what arrived,
  byte for byte.
  - An object read alone, or copied, keeps every octet it is given,
    past its own length too (as ldp4r). A container hands each part
    only the octets its length gives it: `Packet` hands each TLV its
    Length's octets, and a TLV read alone keeps the rest as its
    `trailer`.
- **Every class is built four ways:** from field values, a hash, its
  wire bytes or another instance. `encode` returns wire bytes,
  `to_hash` a hash that round trips through `new`, `to_s` tcpdump's
  form where tcpdump has one. `docs/building-objects.md` is the guide,
  and a test runs it.
  - **A String is always wire bytes.** A field that is a String (a
    digest, a pad, a trailer, an unknown value) goes in a hash.
  - **A constructor does not consume its String.** It reads with
    `byteslice`, never `slice!`.
- **Every codec class has an entry in `test/unit/to_hash_catalog.rb`.**
  A test finds the classes in the code and fails on one without.
- **Tests check round trips** against real captures where there is one.
  One test file per source file, with the same name and `_test.rb`.
- **Every Validation rule has a test named for it.** A test fails on a
  rule without one.
- **Where RFC 7868 is silent or its figure disagrees with what peers
  send**, follow what a peer was measured to send, else Wireshark's
  dissector, and say so in a comment where the class is defined. Each
  such case today: the authentication TLV (FRR's layout, not 6.7.2's
  figure), the TID list (Wireshark's), and the multiprotocol TLVs (the
  RFC's order, with the next hop and exterior where Wireshark reads
  them; no peer sends them).
- **Runtime gems: none.** `ipaddr`, `digest`, `json`, `socket` and
  `yaml` ship with Ruby. A gem needs a reason in the pull request.
- Do not redefine methods of standard library classes.
- Do not mutate string literals. CI runs with
  `--enable-frozen-string-literal`. An octet buffer is `String.new`,
  which is binary, never `+''`.
- Two space indent.
- A new Ruby file starts with the GPL header of `eigrp/packet.rb`, with
  "This file is part of EIGRP4R". The license for now is GPL 3 or later,
  until the owner reviews the licenses of all the repositories
  together.

## Time and execution

As isis and bfd4r (routescope `docs/design/protocol-conventions.md`,
part 8): protocol code never reads the system clock and never sleeps.
`Transport` and `Dual` put every timer on the `Runtime::Scheduler` they
are given and read the time from it; tests run them on a `ManualClock`,
so 80 s of retransmission or 360 s of active time take no real time.
`eigrp4rd`'s `Core` holds that scheduler, and its one loop thread runs
what is due; the sockets' threads and the API only push work to it.
Only `eigrp/runtime/clock.rb` reads the system clock: `test/unit/runtime/time_guard_test.rb` scans `eigrp/`
for `Time.now`, `Process.clock_gettime` and `sleep`.

## The fixtures

Captured on ospflab, 2026-12-14, with tcpdump 4.99 on a Docker bridge,
between FRR 10.7.1 containers (`quay.io/frrouting/frr:10.7.1`), AS 100:

| File | What |
| --- | --- |
| `frr-plain.pcap` | three routers coming up: HELLOs, the INIT exchange, UPDATEs with routes, ACKs; a router paused past its hold time and back |
| `frr-md5.pcap` | MD5 on both, key 1 "secret": HELLOs only, as no neighbor formed in 30 s; FRR's goodbye after `clear ip eigrp neighbors` |
| `frr-hmac-sha-256.pcap` | HMAC-SHA-256 on both: signed HELLOs, and the INIT and End-of-Table UPDATEs with no authentication TLV |

Captured on ospflab, 2026-12-14, on FRR's side of a veth pair, AS 100,
FRR (10.0.1.2) with key 1 "secret" and test/interop/speaker.rb
(10.0.1.1) sending unsigned, which FRR takes, so FRR comes up and signs
its INIT and UPDATEs too (`docs/authentication.md`):

| File | What |
| --- | --- |
| `frr-md5-up.pcap` | FRR 10.7.1, MD5: signed HELLOs, acknowledgments, INIT and UPDATEs; its first HELLO, before vtysh gave it the key, unsigned |
| `frr-10.5.1-md5-up.pcap` | FRR 10.5.1, Ubuntu's, natively, MD5: the same |
| `frr-10.5.1-hmac-sha-256.pcap` | FRR 10.5.1, HMAC-SHA-256: HELLOs whose digests never check, and unsigned UPDATEs |

What they show of FRR, recorded and not chased (amendment 1): its
multicast UPDATE carries a non-zero acknowledgment, which 5.2 forbids
(`ack_on_multicast`); its route TLVs give the MTU as 1; it sends its
UPDATEs unsigned under HMAC-SHA-256; it says goodbye with all six
K-values at 255; and it neither sent a QUERY when a neighbor went nor
advertised a redistributed static route.

## Other daemons are for interop

FRR's `eigrpd` is what eigrp4r is tested against, in the wire tests,
the mixed-vendor test, the fault matrix and routescope's labs. It does
not replace it. Released FRR only, never FRR built from master: the
runner's Ubuntu package in CI and on ospflab for `test/interop`, and
`quay.io/frrouting/frr:10.7.1` for the fixtures.

## Interop in stages, and receive policies

routescope's `docs/design/protocol-conventions.md`, amendments 1 and 2
(approved 2026-12-08, routescope #519), hold in every protocol
repository:

- **Wire interop while a feature is built.** One small required test
  in `test/interop`: each side originates the feature's information
  where it supports it, and each reads the other's. LSDB entries for
  OSPF and IS-IS; routes and attributes for BGP; the session and its
  negotiated detection time for BFD; frames both ways against the
  kernel's VTEP for VXLAN. The feature's spec says which case applies:
  a peer implements it in a release (this test); no peer does (a
  wire-format test against the RFC's encoding instead, peer interop
  recorded as unverified); or nothing changes on the wire (no new wire
  test).
- **Correctness from our own tests**: the catalog, the test tiers, our
  own router in namespaces. FRR is not the reference.
- **The required gate.** Every interop test already in CI stays. A
  feature that claims mixed-vendor forwarding or failover has one
  required test of that claim.
- **FRR's behaviour last.** FRR as the router under test, and the
  fault matrix's peer columns, run only when the feature's spec selects
  them, as its last step. The matrix marks each peer column run,
  deferred or skipped; our own receiver's column is required. What
  this finds in FRR is recorded, not chased.
- **What ran is recorded**: each CI job prints the digest of each FRR
  image it pulls and the version of native FRR. Images stay named by
  tag; one is pinned by digest only if a printed digest shows its tag
  moved.
- **Receive policies** keep decoding, a finding's disposition and
  permission to change state apart. `:rfc` and `:lenient` change
  protocol state the same way; `:lenient` only logs and captures more.
  `:strict` escalates a finding only where its rule allows a choice
  (RFC 7606 section 3 fixes the action for some BGP attributes).

## Running tests

```sh
bundle exec ruby test/run_unit.rb
bundle exec ruby --enable-frozen-string-literal test/run_unit.rb
```

The functional tier needs neither root nor a network:

```sh
bundle exec ruby test/run_functional.rb
```

`test/unit/tcpdump_test.rb` writes our packets to a pcap and holds
tcpdump's reading of them to ours. It omits where tcpdump is not
installed, unless `EIGRP4R_REQUIRE_TCPDUMP` is set; CI sets it.

The interop tier needs root and FRR, natively:

```sh
sudo env "PATH=$PATH" bundle exec ruby test/interop/frr_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/daemon_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/kernel_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/config_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/capture_test.rb
sudo env "PATH=$PATH" bundle exec ruby -I. test/interop/eigrp4rd_frr_test.rb
sudo env "PATH=$PATH" EIGRP4R_FRR_IMAGE=quay.io/frrouting/frr:10.7.1 bundle exec ruby -I. test/interop/eigrp4rd_frr_test.rb
```

`test/interop/daemon_test.rb` runs two `eigrp4rd` in network
namespaces, `kernel_test.rb` their routes in the kernel beside a
static and a RIP route, `config_test.rb` a commit and SIGHUP, and
`capture_test.rb` `eigrp4r capture` on their link; they need root only,
and the last tcpdump.

`frr_test.rb` is the wire check against FRR's `eigrpd` (`docs/interop.md`): two
network namespaces, FRR in one and `test/interop/speaker.rb` (our
`Transport` on a raw socket) in the other; each side takes the other's
route. On Ubuntu 26.04 unload FRR's AppArmor profile for eigrpd first
(`sudo apparmor_parser -R /etc/apparmor.d/eigrpd`); CI does. It omits
when it cannot run, unless `EIGRP4R_REQUIRE_FRR` is set; CI's `interop`
job sets it and is required.

`eigrp4rd_frr_test.rb` holds `eigrp4rd` to FRR: the wire gate from
either side, and the mixed-vendor gate, `eigrp4rd`'s QUERY to FRR and
FRR's REPLY back, with both kernels loop free and traffic through the
new path (`docs/interop.md`). CI runs it on Ubuntu's FRR natively and
again in `quay.io/frrouting/frr:10.7.1`. FRR as the router that queries
is not gated: no FRR release goes Active. `frr_readings.rb` measures
that and FRR's other departures from RFC 7868; run it by hand.

The image, as CI's `image` job builds it; never tag a branch's build
`:latest` on ospflab:

```sh
docker build --target test .
docker build --target capture -t eigrp4r-capture:SHORTSHA .
docker build -t eigrp4r:SHORTSHA .
```

The functional and lab tiers come with the steps that need them
(routescope `docs/design/eigrp.md`, "Tests"). A tier that cannot run
omits unless `EIGRP4R_REQUIRE_DOCKER` or the like is set.

## Rules for agents

- Work on a branch named `claude/<short-topic>`, from `develop-eigrp`,
  with a pull request into `develop-eigrp` ("Branches", above). Never
  push to `master` or `develop-eigrp`.
- Do not stack a pull request on another one's branch.
- One topic per pull request. Small diffs.
- Run the full unit suite before opening a pull request. All tests
  must pass.
- New behaviour needs a test. A fix needs a test that failed before it.
  **Check that the proof proved something:** break the code on
  purpose and see the test fail. Commit before you break it.
- Nothing is merged without the owner's explicit word.
- Larger work starts with a design in routescope's `docs/design/`,
  approved by the owner before any code.
- Update a branch by rebasing on `origin/develop-eigrp` and pushing with
  `--force-with-lease`. Do not merge `develop-eigrp` into it.
- Cite the RFC section in a comment when you write wire format logic.
  Open the RFC and check the section against its text. Never cite from
  memory. The RFCs are in routescope's `specs/rfc/`, with their errata
  in `specs/errata/`.
- Measure rather than recall: what a router sends, what tcpdump prints.
- Work out what the code was built to do before concluding it is
  wrong. Say "I do not know why this is like this" until you know.
- Do not delete or weaken a test to make a change pass.
- If you find a bug you are not fixing, list it in the pull request.
- Keep this file true in the pull request that makes it false.
- Nothing about routescope's cloud plans goes in this repository: not
  its documents, this file, branches, commits or pull requests. It is
  public.
- Write in plain, short sentences: code comments, documents, pull
  requests.

## Sharing ospflab with other sessions

Many sessions work on ospflab at once, each on its own topic. These
rules keep one from undoing another's work: rebuilding an image under a
lab, stopping a gate halfway, editing a lab's files. The reasons are in
routescope's `docs/design/shared-vm.md` (approved 2026-11-22).

1. **An image tagged `:latest` is master.** `~/routescope/tools/vm-update.sh`
   builds it from master, `vtep4r` included. To run a branch or
   a commit, build it under its own tag, `NAME:SHORTSHA`, with
   `~/routescope/tools/vm-build REPO REF --for PURPOSE`, and remove it with
   `--rm` when its runs are done (routescope `docs/vm-build.md`). Never
   build `NAME:latest` from a branch.
2. **The checkouts in `~` stay on main or master.** vm-update pulls them.
   Branch work happens in worktrees, never in `~/REPO`. Leave no change
   or untracked file there: every image built from that checkout is then
   marked edited, and a bundle's manifest says `+edited` (#564).
3. **Do not edit `~/labs`.** To run a lab on another image or with other
   files, `routescope-labs fork LAB NAME` copies it to `~/labs/local/NAME`
   under a lab name of its own, so its containers do not collide with the
   original's. A compose lab's fork shares the one compose project, so it
   starts only when no other compose lab runs. Edit the copy, and
   `routescope-labs retire NAME` when done.
4. **Take the VM's lock around what disturbs others**,
   `~/routescope/tools/vm-lock` (routescope `docs/vm-lock.md`):
   - `exclusive` to restart Docker or routescope, or to stop or redeploy
     a lab you did not start. vm-update takes it itself.
   - `shared` for a gate or a scenario run.

   Run it as the VM's user, with `sudo` inside the command. It waits up
   to 15 minutes; when it gives up (exit 75), ask the user before trying
   again.
5. **A gate's containers have the names of routescope's copy of its
   lab**, `clab-LAB-NODE`. Until the gates run under a name of their own,
   stop routescope's copy through routescope before a gate, and start it
   again after, both under the lock.
6. **A lab run outside routescope** (one only on a branch, deployed by
   hand) is named in `~/vm-changes.md`, with the folder it came from.
7. **Each entry in `~/vm-changes.md` names the session** that made it.

## Where the work is going

The steps are in routescope's `docs/design/eigrp.md`, "Work". The owner
started them on 2026-12-14, in parallel with rip4r, though the design
put RIP first.

| Step | Status |
| --- | --- |
| 1. The codec: the header, every TLV, the checksum, `Validation`, the `to_hash` catalog, `docs/building-objects.md` | Built (#1) |
| 2. `Neighbor` and `Transport` on a manual clock | Built (#2); the wire check against FRR's `eigrpd` with it (#3) |
| 3. `Dual`, `Metric` and `Router` | Built (#4, `docs/dual.md`) |
| 4. `eigrp4rd`, `eigrp4r-cli`, capture; the wire and mixed-vendor checks with FRR | In five topics. 4a, `eigrp4rd` and `eigrp4r-cli` with the file, the raw sockets, the loop, the API and its events (`docs/eigrp4rd.md`): built (#8). 4b, the routes in the kernel with protocol 192 (`docs/eigrp4rd.md`, "The kernel"): built (#9). 4c, `config.*` and SIGHUP (`docs/eigrp4rd.md`, "Its configuration while it runs"): built (#10). 4d, `eigrp4r capture` and `to_capture` on the packet and every TLV (`docs/capture.md`): built (#11). 4e, the wire and mixed-vendor gates with `eigrp4rd` against FRR 10.5.1 and 10.7.1, and FRR's readings (`docs/interop.md`): built (#12). FRR never goes Active, so the mixed-vendor gate checks `eigrp4rd` querying FRR only; FRR querying waits for an FRR release that goes Active (the owner, 2026-12-14) |
| 5. `Fault`, `Behaviour`, the functional tier | In three topics. 5a, `EIGRP::Fault`, one crafted packet per finding, and the functional tier with each sent to our `Router` (`docs/faults.md`): built (#13). 5b, `EIGRP::Behaviour`, the eight of `docs/design/eigrp.md`, each beside our `Router` (`docs/faults.md`, "Behaviours"): built (#14). 5c, the property test on 300 random topologies (`docs/dual.md`, "Tests"), and the two DUAL fixes it found: built (#16) |
| 6. `eigrp4r-sim` and the fault matrix | In two topics. 6a, `eigrp4r-sim`, the injector over HTTP, on eigrp4rd's Runner and raw sockets (`docs/sim.md`): built (#17). 6b, the fault matrix: every catalog entry and behaviour from `eigrp4r-sim` against `eigrp4rd` in network namespaces, held to RFC 7868 in CI's interop job, `docs/fault-matrix.md` held by a unit test: built (#18). `eigrp4rd` meets the RFC on every entry sent; `source_not_link_local` is not sent (IPv6). FRR's column is step 10 |
| 7. Authentication, confirmed on the wire against FRR | MD5 and HMAC-SHA-256 with FRR's digests, per interface, in eigrp4rd and eigrp4r-sim (`docs/authentication.md`): built (#19); the API gives the key only to a user who may change the file. Confirmed one way: every packet FRR 10.5.1 signed with MD5, and 10.7.1 in either mode, checks with its key, and fails with another but an MD5 INIT, whose digest has no key; we sign as FRR does. FRR accepting ours stays unverified, since neither release tested checks a digest it could accept. Under HMAC-SHA-256 FRR's unsigned packets are discarded, as 6.7.2 asks. No authenticated adjacency forms with either release in either mode (the owner, 2026-12-14; routescope `docs/design/eigrp.md`, "From step 7's measurements") |
| 8, 9. routescope's integration, views and labs | Built in routescope, on `master` at 0710875: the integration (routescope #596), and the views and the labs `eigrp-lab` and `eigrp-frr` (routescope #597, `docs/design/eigrp-views.md`) |
| 10. FRR's behaviour | FRR's column of the fault matrix and the behaviours, FRR's eigrpd the receiver (`test/interop/fault_matrix_frr_test.rb`); each column saved in `docs/fault-matrix.json`; `frr-behaviour.yml` runs FRR 10.7.1 on Mondays, on demand and when the catalog, behaviours, sim or matrix change, and records, gating nothing. FRR 10.7.1 differs from the RFC on seven entries; 10.5.1's eigrpd aborts on two (`docs/interop.md`) |
