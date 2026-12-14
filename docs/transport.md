# The transport: neighbors and reliable delivery

`EIGRP::Transport` covers neighbor discovery and the reliable transport
of RFC 7868 sections 5.2 and 5.3, for one router. `EIGRP::Neighbor`
holds one neighbor's state. Neither has a socket, a thread or a clock of
its own:

- received octets come in through `receive`;
- every timer goes on the `Runtime::Scheduler` it is given;
- everything it does goes out as an event.

The daemon of step 4 gives it sockets and a real clock. The tests give
it `test/support/wire.rb` and a `ManualClock`.

## Events

| Event | When |
| --- | --- |
| `Send(packet, interface, to)` | a packet to put on the wire; `to` is `:multicast` or the neighbor's address |
| `NeighborNew(neighbor)` | a HELLO from a neighbor we do not know: it is pending, and our INIT UPDATE goes to it (5.3.5) |
| `NeighborUp(neighbor)` | it acknowledged our INIT UPDATE |
| `NeighborDown(neighbor, reason)` | `:hold_time_expired`, `:goodbye`, `:retry_limit`, `:peer_restart` or `:k_value_mismatch` |
| `Deliver(packet, neighbor)` | a packet for `Dual`, after its acknowledgment is processed; the neighbor may still be pending |
| `Discard(packet, findings, verdict, ...)` | not taken: `Validation`'s verdict, under the receive policy |
| `Record(packet, findings, ...)` | taken, with findings to log: `ack_on_multicast`, `update_from_pending` |
| `Ignore(packet, :unknown_neighbor, ...)` | a packet other than a HELLO from no neighbor we know |

The layer above sends with `send_to(neighbor, packet)` and
`multicast(interface, packet)`. Both return the sequence number given to
the packet. `reset(neighbor, reason)` takes a neighbor down as the hold
time would, with the reason given: `EIGRP::Router` passes
`:stuck_in_active` for a neighbor stuck in Active (`docs/dual.md`).

## Settings

| Setting | Default | |
| --- | --- | --- |
| `hello_interval` | 5 s | 5.3.2 |
| `hold_time` | 15 | the Hold Time we advertise: three HELLO intervals (5.3.2) |
| `rto_min`, `rto_max` | 0.2 s, 5 s | the bounds of one try's retransmission timeout |
| `rto_factor` | 6 | the RTO is this times the SRTT |
| `retries` | 16 | transmissions of a packet in all, the first send included (one send and 15 retransmissions), before the neighbor is reset with no acknowledgment; with the RTO at 5 s, the last at 75 s and the reset at 80 s |

Before any round trip is measured, the RTO is `rto_max`. This matches
Figure 9, which retransmits "5 seconds later". The SRTT is smoothed as
TCP's is (RFC 6298, with alpha 1/8). A packet sent more than once gives
no sample (Karn's rule).

## Where the RFC needed reading

- **Sequence numbers have gaps.** 6.5 makes the number "unique with
  respect to a sending router": the sender has one counter for all its
  neighbors. So a neighbor sees gaps. In `test/fixtures/frr-plain.pcap`,
  10.88.0.13 sends 10.88.0.12 sequence 1 and then 3, and FRR takes 3
  and acknowledges it. `Validation`'s `out_of_order` is therefore a
  packet older than the last one taken, in 32-bit sequence space.
  Anything newer is in order. An UPDATE with the INIT-Flag starts the
  count again; its repeat is still a duplicate. An INIT repeats only an
  INIT: FRR's eigrpd restarts an adjacency with an INIT that can carry
  the number of the plain UPDATE before it (`docs/interop.md`), and
  that is a restart, not a duplicate.
- **A duplicate is the same packet again.** 5.2 says "Duplicate packets
  are also discarded upon receipt", and acknowledged. A duplicate is a
  retransmission: the number already taken, on the same packet, its
  opcode, its flags but the CR-Flag (Figure 8 sends a multicast packet
  again by unicast) and its TLVs. FRR's eigrpd also sends a different
  packet under a number it used before, against 6.5's "unique with
  respect to a sending router": an End-of-Table and then a multicast
  UPDATE, or an UPDATE and then a REPLY (`docs/interop.md`). Dropped,
  that REPLY would leave the route Active until SIA. So such a packet is
  taken and acknowledged, with the finding `sequence_reused`, recorded;
  `:strict` discards it as a duplicate. The owner's decision,
  2026-12-14.
- **Conditional receive.** 6.7.3 says each address in a SEQUENCE TLV "is
  a neighbor that should not enter Conditionally Received mode". 6.5
  says a router enters CR-Mode on a HELLO with a SEQUENCE TLV, and
  Figure 8 agrees: B, listed, "does not set CR-Mode", while C and D,
  not listed, enter it and take UPDATE 101. The paragraph after
  Figure 8 says B "does not find its address ... so it enters CR-Mode".
  That looks like a wording error in that paragraph alone: its next
  sentence, that B discards the CR-flagged packet and does not
  acknowledge it, holds only if B stays out of CR-Mode. No erratum
  covers it (`specs/errata/rfc7868.json` in routescope, read
  2026-12-14). So a listed neighbor stays out of CR-Mode and an
  unlisted one enters it. Figure 8 then has A send 100 again to B by
  unicast, and 101 by unicast once B acknowledges 100: C and D go on
  taking multicast UPDATEs while B catches up in order. A packet with the CR-Flag from a neighbor we
  are not in CR-Mode for is `not_in_cr_mode`: dropped and not
  acknowledged (5.2).
- **Every neighbor behind.** When every up neighbor on an interface
  still owes an acknowledgment, 5.2 says EIGRP "should reschedule the
  transmission". Nothing is multicast then: each neighbor gets the
  packet by unicast in its turn.
- **One packet in flight per neighbor.** The next packet waits for the
  acknowledgment of the one before (Figure 9, step 2). A unicast packet
  carries the acknowledgment owed. When none goes, the acknowledgment
  goes alone as a HELLO with no TLV and a non-zero acknowledgment
  number, which 6.5 says "should be decoded as an ACK packet".
- **The acknowledgment comes before the contents.** An UPDATE that
  acknowledges our INIT brings the neighbor up first and is then
  delivered. A multicast packet's acknowledgment clears no queue
  (docs/design/eigrp.md in routescope).

## Not here yet

- Interfaces going up and down, and sockets: step 4.
- Graceful restart (the RS and EOT flags): a later specification.
- Packet pacing on slow links (5.2.1), and jitter on HELLOs.
