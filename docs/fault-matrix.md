# The fault matrix

What each receiver does with each crafted packet of `EIGRP::Fault` and
each `EIGRP::Behaviour` (`docs/faults.md`), sent by `eigrp4r-sim`
(`docs/sim.md`), against what RFC 7868 expects.

**Generated** by `test/interop/fault_matrix_test.rb` on 2026-12-14, Linux 7.0.0-43-generic,
eigrp4r 0.1.0, Ruby 3.3.8. Do not edit it by hand; run again, as root:

```sh
sudo EIGRP4R_MATRIX_DOC=docs/fault-matrix.md ruby -I. test/interop/fault_matrix_test.rb
```

eigrp4r-sim and the receiver are each in a network namespace of
`test/interop/pair.rb`, on one link. For each entry the sim forms a new
adjacency with the receiver, HELLOs every second and a hold time of 3 s,
then sends the entry with the packets it needs first. What the receiver
did is read on the wire, as the sim saw it:

- **A HELLO entry**: the sim goes silent and sends only the entry, every
  half second for 6 s, twice its hold time. Only a HELLO the receiver
  takes restarts its hold timer: **kept up**, or **went down** with the
  receiver's reason.
- **An UPDATE entry**: whether the receiver took the entry's route, and
  whether it acknowledged the entry. "Acknowledged again" is a second
  acknowledgment of a number already acknowledged.

eigrp4rd also names the findings it logged. A cell in bold differs from
what the RFC expects. "record" is where the RFC gives the receiver no
action: the matrix records what it does.

| Case | What | RFC expects | eigrp4rd |
| --- | --- | --- | --- |
| `truncated` | a packet of 12 octets, under the 20-octet header | discard (6.5) | went down: hold_time_expired; finding: truncated |
| `bad_checksum` | a HELLO whose checksum is not the one its octets call for | discard (6.5) | went down: hold_time_expired; finding: bad_checksum |
| `bad_version` | a HELLO of header version 3 | discard (6.5) | went down: hold_time_expired; finding: bad_version |
| `unknown_vrid` | a HELLO for virtual router 0x8000, the Unicast Service Family | discard (6.5) | went down: hold_time_expired; finding: unknown_vrid |
| `as_mismatch` | a HELLO for another autonomous system | ignore (6.5) | went down: hold_time_expired; finding: as_mismatch |
| `bad_tlv_length` | an UPDATE whose last TLV, of Length 40, ends after 4 of its octets | discard (6.6) | route not taken; not acknowledged; finding: bad_tlv_length |
| `auth_mismatch` | an UPDATE with an MD5 authentication TLV, to a receiver that uses none | discard (6.7.2) | **route taken; acknowledged; no finding** (eigrp4rd checks no authentication until step 7) |
| `source_not_link_local` | a HELLO from 2001:db8::2, an IPv6 address that is not link-local | discard (6.1) | not run: an IPv6 source, and eigrp4r-sim sends IPv4 only |
| `k_value_mismatch` | a HELLO with K-values 1 1 1 0 0 0, not 1 0 1 0 0 0 | no_adjacency (5.3.2) | went down: k_value_mismatch; finding: k_value_mismatch |
| `ack_on_multicast` | a multicast UPDATE with acknowledgment 7 | record (5.2) | route taken; acknowledged; finding: ack_on_multicast |
| `duplicate` | the same UPDATE again, under the number already taken | discard_and_ack (5.2) | route taken; acknowledged again; finding: duplicate |
| `sequence_reused` | an UPDATE for another route, under the number already taken | record (5.2, 6.5) | route taken; acknowledged again; finding: sequence_reused |
| `out_of_order` | UPDATE 2 after UPDATE 3 | drop (5.2) | route not taken; not acknowledged; finding: out_of_order |
| `update_from_pending` | an UPDATE before the peer has sent its INIT | record (5.3.4, 5.3.5) | route not taken; acknowledged; neighbor pending; finding: update_from_pending |
| `not_in_cr_mode` | an UPDATE with the CR-Flag, to a receiver not in CR-Mode | drop (5.2, 6.5) | route not taken; not acknowledged; finding: not_in_cr_mode |

## Behaviours

Each behaviour runs as the neighbor of a new adjacency, as
`docs/faults.md` describes it. The receiver runs with an active time
of 4 s, so stuck in active comes within seconds. Each cell is what the
receiver did, read from the sim and from its log.

| Behaviour | What | RFC expects | eigrp4rd |
| --- | --- | --- | --- |
| `silent` | stops sending | the neighbor goes at hold time, DUAL is told (5.3.1) | went down: hold_time_expired |
| `no_ack` | never acknowledges | 16 transmissions in all, the first send included (one send and 15 retransmissions), each RTO at most 5 s: the last at 75 s, the reset at 80 s (5.2) | 16 QUERY transmissions, then went down: retry_limit |
| `no_reply` | acknowledges a QUERY and never replies | the acknowledgment clears nothing; SIA-QUERY at half the SIA time, then stuck in active (4.4.1) | 1 SIA-QUERY, then stuck in active, went down: stuck_in_active |
| `sia_reply` | answers every SIA-QUERY with SIA-REPLY and never with REPLY | each SIA-REPLY extends the ACTIVE timer by a half-interval; after the third, stuck in active (4.4.1.1) | 3 SIA-QUERYs, then stuck in active, went down: stuck_in_active |
| `k_mismatch` | sends other K-values | no adjacency (5.3.2) | no adjacency; finding: k_value_mismatch |
| `skip_init` | sends routes before the INIT exchange ends | nothing sent to it until it acknowledges (5.3.5) | pending, nothing but its INIT sent to it, then up; route taken once up; finding: update_from_pending |
| `flap` | withdraws and gives back a route | the route goes Active only when no feasible successor remains (3.2) | withdrawn and given back; Active on the withdrawal, with no feasible successor on one link |
| `reorder` | sends sequenced packets out of order | out-of-order ones dropped and sent again by it (5.2) | late copies dropped as out of order; every route stands |

Differs from the RFC: eigrp4rd on `auth_mismatch`.
