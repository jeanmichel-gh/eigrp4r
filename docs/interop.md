# Interop with FRR's eigrpd

eigrp4r is checked against FRR's `eigrpd` in stages (routescope
`docs/design/protocol-conventions.md`, amendment 1). FRR is the peer we
have, not the reference: our own tests hold eigrp4r to RFC 7868. This
page covers what runs now and what FRR was seen to do.

Three checks run in CI's `interop` job, each a required check: the
speaker's wire check below, and `eigrp4rd`'s two gates, on FRR 10.5.1
(Ubuntu's package, natively) and again on FRR 10.7.1, the newest
release, in `quay.io/frrouting/frr:10.7.1`.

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

## The gates with eigrp4rd, `test/interop/eigrp4rd_frr_test.rb`

Step 4's two gates (routescope `docs/design/eigrp.md`, "Tests"), with
`eigrp4rd` itself. `test/interop/net.rb` builds the lab: network
namespaces on veth pairs, each node `eigrp4rd` or FRR's `zebra` and
`eigrpd`. Link n is 10.0.n.0/24, node i's loopback 192.0.2.i/32 on
`dummy0`, and every interface sends a HELLO each second with a Hold Time
of 3 s. FRR runs natively, or with `EIGRP4R_FRR_IMAGE` in a container of
that image whose network namespace is the node's.

- **The wire.** One link with a delay of 100 on both ends, started from
  either side: FRR first, then `eigrp4rd` first. The adjacency comes up
  both ways. `eigrp4rd` receives FRR's loopback with delay 2560,
  bandwidth 25600, hop count 0, and computes RD 28160 and FD 53760. FRR
  computes the same, 53760/28160, for ours. Each kernel holds the route
  through the other.
- **Mixed-vendor convergence.** s and d are `eigrp4rd`, b is FRR, every
  link a delay of 10:

  ```
        s --- d
         \   /
           b
  ```

  s reaches d's loopback directly (FD 30720), and through b at 33280
  with RD 30720, which is not below the FD: b is no feasible successor.
  The s–d link is cut with netem, both ways, so each side finds it by
  its Hold Time. s goes Active and sends a QUERY to b with the
  destination unreachable. b's successor is d, so FRR replies with its
  distance through d, 5120 in delay. s goes Passive through b, FD 33280.
  The test reads both kernels through the change, b, then s, then b
  again, and finds no loop. The failed next hop leaves s's kernel and
  does not come back, the QUERY and the REPLY are read from `eigrp4r
  capture` on s's link to b, and a ping from s's loopback reaches d's
  loopback through b. It takes about 12 s natively and 17 s in Docker.

The design asks for convergence "both ways round", with FRR as the
router that queries too. No FRR release does that: FRR's `eigrpd` never
goes Active (below). So the gate checks the half FRR can do, and the
other half waits for an FRR release whose `eigrpd` goes Active (the
owner's decision, 2026-12-14).

### Setting FRR up

FRR 10.5.1 and 10.7.1 take an interface's EIGRP settings only in one
order, so `net.rb` gives them through `vtysh` once the daemons run:

- read from the file at start, `delay`, `ip hello-interval eigrp` and
  `ip hold-time eigrp` fail validation ("internal inconsistency");
- they fail too on an interface in no EIGRP `network`;
- a route learned before the interface's delay changes keeps a path at
  the old metric beside the new one (10.7.1 showed it with next hop
  0.0.0.0), and the interface's connected network gains a second
  `Connected` entry at each change;
- 10.7.1 refuses `passive-interface` before the interface's `network`.

So `net.rb` configures `router eigrp`, its networks, every link passive,
then each interface's `eigrp bandwidth`, `delay` and timers, then the
links active. The bandwidth is `eigrpd`'s own: `zebra`'s `bandwidth`
goes through `mgmtd`, which the lab does not run.

## What FRR does, recorded and not chased

`test/interop/frr_readings.rb` measures the six below, on FRR
natively or in `EIGRP4R_FRR_IMAGE`'s container. It prints what RFC 7868
asks and what FRR did. It gates nothing, and CI does not run it:

```sh
sudo env "PATH=$PATH" bundle exec ruby test/interop/frr_readings.rb
sudo env "PATH=$PATH" EIGRP4R_FRR_IMAGE=quay.io/frrouting/frr:10.7.1 bundle exec ruby test/interop/frr_readings.rb
```

Measured 2026-12-14 on FRR 10.5.1 and 10.7.1. Both did the same in every
reading.

1. **It never goes Active when its successor is lost.** FRR as s in the
   triangle above, its successor d lost by the Hold Time. 3.5's event 4
   has the route go Active and query every neighbor. FRR dropped d from
   its neighbors and kept the route Passive through d, FD 30720, in its
   table and in the kernel, for 15 s and more. b saw no QUERY.
2. **It keeps a route its successor withdraws.** Its successor, our
   speaker, sends an UPDATE with the route unreachable, and FRR
   acknowledges it. 3.5: "the topology table is updated with the new
   metric information". FRR kept the route Passive, FD 7680, and
   installed, for 10 s and more. Neither neighbor got a QUERY.
3. **It answers a QUERY from its successor with its distance through the
   querier.** The triangle with b–d at a delay of 100, so b reaches d
   through s. s, `eigrp4rd`, loses d and queries b with the destination
   unreachable. 3.5's event 2 records that metric, and b's path through
   d (RD 28160, below its FD 33280) is a feasible successor: b should
   stay Passive and reply 53760. FRR kept s as its successor and
   replied 33280, its distance through s. s took it, the only reply, and
   went Passive through b, which went through s: a loop that lasted, and
   a ping from s to d lost every packet.
4. **It sends different packets under one sequence number.** 6.5: a
   sequence number "unique with respect to a sending router". FRR sends
   an End-of-Table by unicast and then a multicast UPDATE under the same
   number, and in the convergence gate an UPDATE and then its REPLY.
   `test/fixtures/frr-plain.pcap` has it too, between FRR routers. A
   receiver that drops such a packet as a duplicate loses it, so
   `eigrp4rd` takes it, with the finding `sequence_reused`
   (`docs/transport.md`).
5. **It passes on a route's vector without the link.** FRR between two
   `eigrp4rd`, its link to g at 10 Mb/s. 5.6.1.1: one hop further, the
   slowest bandwidth stays and the hop count grows. FRR sent g's
   loopback on with bandwidth 25600 (100 Mb/s) and hop count 0, where
   256000 and 1 are due, and its own FD was 30720, not 261120. Its
   delay, 5120, adds the link's.

6. **It sends classic metrics only, and ignores wide ones.** Every
   route TLV FRR sent was the classic IPv4 Internal Route TLV. Our
   speaker's route in a Multiprotocol Internal Route TLV with wide
   metrics (6.9.3) FRR acknowledged and did not take: no entry, no
   route. So `eigrp4rd`'s wide-metric TLVs have no peer to check them
   (routescope `docs/design/eigrp.md`, the owner's answer 5); the codec's
   own octets are tested against 6.9's layout.

What FRR's `eigrpd` keeps installed while Active, and its SIA timer,
cannot be read: it never goes Active. FRR 10.7.1 (2026-08-31) is its
newest release; changes to `eigrpd` merged since, such as FRR #23767
(OpenEIGRP integration support, 2026-11-12), are in no release and were
not measured.

Earlier readings:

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
  FRR sent no QUERY when a neighbor was lost, and reading 1 above.

The fixtures of step 1 (`test/fixtures/`, FRR 10.7.1 in Docker) record
more: a multicast UPDATE with a non-zero acknowledgment, UPDATEs left
unsigned under HMAC-SHA-256, and no adjacency under MD5.
`docs/authentication.md` says why, and what FRR does with ours.

## FRR as the receiver of the fault matrix, `test/interop/fault_matrix_frr_test.rb`

Step 10 (routescope `docs/design/eigrp.md`): every entry of
`EIGRP::Fault` and every `EIGRP::Behaviour`, sent by `eigrp4r-sim` to
FRR's `eigrpd`. FRR's column of `docs/fault-matrix.md` is FRR 10.7.1's,
the release CI runs (`.github/workflows/frr-behaviour.yml`, on Mondays,
on demand, and when the catalog, the behaviours, the sim or the matrix
change). It records, and holds FRR to nothing.

Measured 2026-12-15 on ospflab:

- **FRR 10.7.1 takes what RFC 7868 has it discard.** A HELLO with a bad
  checksum, header version 3, or virtual router 0x8000 keeps the
  adjacency up; an UPDATE whose last TLV runs past its end, or with an
  MD5 TLV when FRR uses none, has its route taken and acknowledged; so
  does an out-of-order UPDATE, and one with the CR-Flag when FRR is not
  in CR-Mode. The document lists each.
- **FRR 10.5.1's eigrpd aborts on two entries.** `truncated`, a packet
  of 12 octets: "stream_forward_getp(): assertion (0) failed", from
  `eigrp_read`. `bad_tlv_length`: "stream_getl(): assertion (0)
  failed", from `eigrp_read_ipv4_tlv`. 10.7.1 does neither. The test
  records such a cell as "eigrpd aborted" and starts FRR again.
- **On some adjacencies FRR runs no hold timer.** `show ip eigrp
  neighbors` prints `-` in Hold, and FRR keeps a neighbor that has gone
  silent for 20 s and more; on the others it drops it at its 3 s hold
  time. Seen on 10.5.1 and 10.7.1, once in each whole run. A HELLO entry
  and `silent` need the timer, so the test forms the adjacency again
  until FRR runs one, and prints how many tries it took. This may be why a
  gone neighbor's routes stay, above.
- **It keeps a neighbor it took down for other K-values,** listed as
  Down. In 10.7.1 it stayed through `clear ip eigrp neighbors`, and only
  a restart forgot it.
- **It never goes Active,** as reading 1 found: under `no_ack`,
  `no_reply` and `sia_reply` it sent nothing for 90 s.

In FRR's image, `pkill -x zebra` finds no process, and nothing reaps a
daemon that exits, so the test stops FRR by pid and waits until both
daemons are gone or zombies.
