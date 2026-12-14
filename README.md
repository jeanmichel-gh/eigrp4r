# eigrp4r

EIGRP in Ruby (RFC 7868): a library to build, parse and check EIGRP
packets, valid or not, the router `eigrp4rd` with DUAL and the reliable
transport, the injector `eigrp4r-sim`, `eigrp4r-cli` and
`eigrp4r capture`, for routing labs and protocol tests. FRR's `eigrpd`
is the interop check.

The design is routescope's `docs/design/eigrp.md`, approved 2026-12-09.
It is built to routescope's `docs/design/protocol-conventions.md`.

Nothing is built yet. The first version is developed on the `develop`
branch and merged into `master` when it is finished (`CLAUDE.md`,
"Branches").
