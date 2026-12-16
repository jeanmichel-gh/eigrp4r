# eigrp4r

EIGRP in Ruby (RFC 7868): a library to build, parse and check EIGRP
packets, valid or not, the router `eigrp4rd` with DUAL and the reliable
transport, the injector `eigrp4r-sim`, `eigrp4r-cli` and
`eigrp4r capture`, for routing labs and protocol tests. FRR's `eigrpd`
is the interop check.

The design is routescope's `docs/design/eigrp.md`, approved 2026-12-09.
It is built to routescope's `docs/design/protocol-conventions.md`.

The first version is developed on the `develop-eigrp` branch and merged
into `master` when it is finished (`CLAUDE.md`, "Branches"). Built so
far:

- the codec, every packet and TLV of RFC 7868 section 6, and the
  receive rules (`docs/building-objects.md`);
- neighbors and the reliable transport of sections 5.2 and 5.3
  (`docs/transport.md`), checked on the wire against FRR's `eigrpd`
  (`docs/interop.md`);
- DUAL, section 3: the topology table, the sixteen transitions, the
  active time, and the classic metric, with a property test on 300
  random topologies (`docs/dual.md`);
- `eigrp4rd` and `eigrp4r-cli`: the router on raw sockets, its file,
  its API and events, its routes in the kernel with protocol 192, no
  other protocol's touched, and its configuration changed while it runs
  through `config.*` or SIGHUP (`docs/eigrp4rd.md`);
- `eigrp4r capture`: EIGRP frames captured with tcpdump, or read from a
  pcap, dissected with every field's offset, as JSON lines for
  routescope's packet pane (`docs/capture.md`);
- `eigrp4rd` against FRR's `eigrpd` 10.5.1 and 10.7.1: the adjacency and
  routes both ways, and convergence when `eigrp4rd` loses a link and
  queries FRR; what FRR does where it parts from RFC 7868, measured
  (`docs/interop.md`);
- `EIGRP::Fault`: one crafted packet for each receive rule, each sent to
  our router under each receive policy; `EIGRP::Behaviour`, eight
  neighbors that misbehave over time, each run beside it
  (`docs/faults.md`);
- `eigrp4r-sim`: an EIGRP neighbor driven over HTTP, which advertises
  routes with any vector, sends any packet or fault, and runs a
  behaviour (`docs/sim.md`);
- the fault matrix: what `eigrp4rd` and FRR's `eigrpd` do with every
  fault and behaviour from `eigrp4r-sim`, against what RFC 7868 expects
  (`docs/fault-matrix.md`);
- authentication, MD5 and HMAC-SHA-256 per interface, with FRR's
  digests: we check what FRR signs and sign as FRR does
  (`docs/authentication.md`);
- the images routescope builds from the `Dockerfile`: `eigrp4r`, with
  `eigrp4rd`, `eigrp4r-cli` and `eigrp4r-sim`, and `eigrp4r-capture`.
