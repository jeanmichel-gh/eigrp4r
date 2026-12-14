# Interop with FRR's eigrpd

eigrp4r is checked against FRR's `eigrpd` in stages (routescope
`docs/design/protocol-conventions.md`, amendment 1). FRR is the peer we
have, not the reference: our own tests hold eigrp4r to RFC 7868. This
page covers what runs now and what FRR was seen to do.

## The wire check, `test/interop/frr_test.rb`

Stage 1: each side originates a route and the other takes it.
`test/interop/lab.rb` sets up two network namespaces joined by a veth
pair, 10.0.12.0/24:

- **FRR's side:** FRR's `zebra` and `eigrpd`, run natively, in AS 100.
  They advertise 10.9.1.0/24 from a dummy interface.
- **Our side:** `test/interop/speaker.rb`, which is `EIGRP::Transport`
  on a raw IP socket (protocol 88) with the system's clock. Once FRR is
  up, it sends FRR one UPDATE with an internal route to 10.8.0.0/16.
  It sends with what FRR sends with: TTL 1 and TOS 0xc0.

The speaker is a test harness, not the daemon. Step 4's `eigrp4rd`
brings the sockets, netlink and the API.

The test checks:

- FRR lists us as a neighbor, and we bring it up;
- FRR installs 10.8.0.0/16 through 10.0.12.1;
- we take 10.9.1.0/24 from FRR;
- every packet FRR sent us comes back byte for byte through our codec,
  with a good checksum and no TLV we could not parse;
- FRR reads our goodbye (K1 to K5 at 255) and drops us at once, well
  before the Hold Time.

It needs root, iproute2 and FRR. On Ubuntu 26.04, FRR's AppArmor
profile for eigrpd must be unloaded first, since it denies the pid file
under a pathspace. It omits when it cannot run, unless
`EIGRP4R_REQUIRE_FRR` is set. CI's `interop` job sets it, prints the FRR
it ran, and is a required check.

## What FRR does, recorded and not chased

Seen with FRR 10.5.1 (Ubuntu 26.04's package), 2026-12-14:

- **A crossing INIT is ignored.** When our INIT UPDATE crosses FRR's
  own, FRR neither takes nor acknowledges ours. Our retransmission 5 s
  later it takes as a peer restart ("peer restarted" in its log): it
  resets the adjacency and sends a new INIT, which acknowledges ours.
  The adjacency then forms. Without a crossing it forms at once. So a
  run takes 2 to 6 s to come up.
- **Its new INIT reuses a sequence number.** The new INIT can carry the
  same sequence number as the plain UPDATE FRR sent just before. That
  is why `Transport` treats an INIT as a repeat only of an INIT
  (`test_an_init_with_the_number_of_a_plain_update_is_a_restart`).
- **The classic MTU is little-endian.** FRR writes the classic route
  TLV's 3-octet MTU field little-endian, so 1500 arrives as 0xdc0500
  (14419200). RFC 7868 6.8.2 draws the field but names no byte order.
  Every other field FRR sends is big-endian, and Wireshark's
  `packet-eigrp.c` reads this one big-endian too, as we do.
- **A gone neighbor's routes stay.** After our goodbye, and with FRR
  having no other neighbor, FRR kept our 10.8.0.0/16 installed through
  10.0.12.1 for at least 60 s. This matches the step 1 captures, where
  FRR sent no QUERY when a neighbor was lost.

The fixtures of step 1 (`test/fixtures/`, FRR 10.7.1 in Docker) record
more: a multicast UPDATE with a non-zero acknowledgment, UPDATEs left
unsigned under HMAC-SHA-256, and no adjacency under MD5.
