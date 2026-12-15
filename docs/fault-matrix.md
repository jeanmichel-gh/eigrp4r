# The fault matrix

What each receiver does with each crafted packet of `EIGRP::Fault` and
each `EIGRP::Behaviour` (`docs/faults.md`), sent by `eigrp4r-sim`
(`docs/sim.md`), against what RFC 7868 expects.

**Generated**, a column per receiver, each from its own run, kept in
`docs/fault-matrix.json`:

- eigrp4rd: `test/interop/fault_matrix_test.rb` on 2026-12-15, Linux 7.0.0-43-generic, eigrp4r 0.1.0, Ruby 3.3.8.
- FRR: `test/interop/fault_matrix_frr_test.rb` on 2026-12-15, Linux 7.0.0-43-generic, quay.io/frrouting/frr:10.7.1, eigrp4r 0.1.0, Ruby 3.3.8.

Do not edit it by hand; run a column again, as root:

```sh
sudo env "PATH=$PATH" EIGRP4R_MATRIX_DOC=1 ruby -I. test/interop/fault_matrix_test.rb
sudo env "PATH=$PATH" EIGRP4R_MATRIX_DOC=1 EIGRP4R_FRR_IMAGE=quay.io/frrouting/frr:10.7.1 ruby -I. test/interop/fault_matrix_frr_test.rb
```

eigrp4rd's column is held to the RFC on every pull request. FRR's
records what FRR does and holds it to nothing (routescope
`docs/design/eigrp.md`, step 10). It runs on Mondays, on demand, and
when the catalog, the behaviours, the sim or the matrix change
(`.github/workflows/frr-behaviour.yml`).

eigrp4r-sim and the receiver are each in a network namespace, on one
link. For each entry the sim forms a new adjacency with the receiver,
HELLOs every second and a hold time of 3 s, then sends the entry with
the packets it needs first. What the receiver did is read on the wire,
as the sim saw it, and from the receiver itself:

- **A HELLO entry**: the sim goes silent and sends only the entry, every
  half second for 6 s, twice its hold time. Only a HELLO the receiver
  takes restarts its hold timer: **kept up**, or **went down** with the
  receiver's reason.
- **An UPDATE entry**: whether the receiver took the entry's route, and
  whether it acknowledged the entry. "Acknowledged again" is a second
  acknowledgment of a number already acknowledged.

eigrp4rd also names the findings it logged; FRR logs none. A cell in
bold differs from what the RFC expects. "record" is where the RFC gives
the receiver no action: the matrix records what it does.

| Case | What | RFC expects | eigrp4rd | FRR |
| --- | --- | --- | --- | --- |
| `truncated` | a packet of 12 octets, under the 20-octet header | discard (6.5) | went down: hold_time_expired; finding: truncated | went down: holding_time_expired |
| `bad_checksum` | a HELLO whose checksum is not the one its octets call for | discard (6.5) | went down: hold_time_expired; finding: bad_checksum | **kept up** |
| `bad_version` | a HELLO of header version 3 | discard (6.5) | went down: hold_time_expired; finding: bad_version | **kept up** |
| `unknown_vrid` | a HELLO for virtual router 0x8000, the Unicast Service Family | discard (6.5) | went down: hold_time_expired; finding: unknown_vrid | **kept up** |
| `as_mismatch` | a HELLO for another autonomous system | ignore (6.5) | went down: hold_time_expired; finding: as_mismatch | went down: holding_time_expired |
| `bad_tlv_length` | an UPDATE whose last TLV, of Length 40, ends after 4 of its octets | discard (6.6) | route not taken; not acknowledged; finding: bad_tlv_length | **route taken; acknowledged** |
| `auth_mismatch` | an UPDATE with an MD5 authentication TLV, to a receiver that uses none | discard (6.7.2) | route not taken; not acknowledged; finding: auth_mismatch | **route taken; acknowledged** |
| `source_not_link_local` | a HELLO from 2001:db8::2, an IPv6 address that is not link-local | discard (6.1) | not run: an IPv6 source, and eigrp4r-sim sends IPv4 only | not run: an IPv6 source, and eigrp4r-sim sends IPv4 only |
| `k_value_mismatch` | a HELLO with K-values 1 1 1 0 0 0, not 1 0 1 0 0 0 | no_adjacency (5.3.2) | went down: k_value_mismatch; finding: k_value_mismatch | went down: listed down |
| `ack_on_multicast` | a multicast UPDATE with acknowledgment 7 | record (5.2) | route taken; acknowledged; finding: ack_on_multicast | route taken; acknowledged |
| `duplicate` | the same UPDATE again, under the number already taken | discard_and_ack (5.2) | route taken; acknowledged again; finding: duplicate | route taken; acknowledged again |
| `sequence_reused` | an UPDATE for another route, under the number already taken | record (5.2, 6.5) | route taken; acknowledged again; finding: sequence_reused | route taken; acknowledged again |
| `out_of_order` | UPDATE 2 after UPDATE 3 | drop (5.2) | route not taken; not acknowledged; finding: out_of_order | **route taken; acknowledged** |
| `update_from_pending` | an UPDATE before the peer has sent its INIT | record (5.3.4, 5.3.5) | route not taken; acknowledged; neighbor pending; finding: update_from_pending | route taken; not acknowledged; neighbor pending |
| `not_in_cr_mode` | an UPDATE with the CR-Flag, to a receiver not in CR-Mode | drop (5.2, 6.5) | route not taken; not acknowledged; finding: not_in_cr_mode | **route taken; not acknowledged** |

## Behaviours

Each behaviour runs as the neighbor of a new adjacency, as
`docs/faults.md` describes it. eigrp4rd runs with an active time of
4 s, so stuck in active comes within seconds; FRR keeps its own. Each
cell is what the receiver did, read from the sim and from the receiver.

| Behaviour | What | RFC expects | eigrp4rd | FRR |
| --- | --- | --- | --- | --- |
| `silent` | stops sending | the neighbor goes at hold time, DUAL is told (5.3.1) | went down: hold_time_expired | went down after 2.9 s: holding_time_expired |
| `no_ack` | never acknowledges | 16 transmissions in all, the first send included (one send and 15 retransmissions), each RTO at most 5 s: the last at 75 s, the reset at 80 s (5.2) | 16 QUERY transmissions, then went down: retry_limit | never Active; nothing sent; kept up 90 s |
| `no_reply` | acknowledges a QUERY and never replies | the acknowledgment clears nothing; SIA-QUERY at half the SIA time, then stuck in active (4.4.1) | 1 SIA-QUERY, then stuck in active, went down: stuck_in_active | never Active; nothing sent; kept up 90 s |
| `sia_reply` | answers every SIA-QUERY with SIA-REPLY and never with REPLY | each SIA-REPLY extends the ACTIVE timer by a half-interval; after the third, stuck in active (4.4.1.1) | 3 SIA-QUERYs, then stuck in active, went down: stuck_in_active | never Active; nothing sent; kept up 90 s |
| `k_mismatch` | sends other K-values | no adjacency (5.3.2) | no adjacency; finding: k_value_mismatch | no adjacency; FRR lists it down |
| `skip_init` | sends routes before the INIT exchange ends | nothing sent to it until it acknowledges (5.3.5) | pending, nothing but its INIT sent to it, then up; route taken once up; finding: update_from_pending | pending at first; route taken before the INIT exchange ended; then up; route taken once up |
| `flap` | withdraws and gives back a route | the route goes Active only when no feasible successor remains (3.2) | withdrawn and given back; Active on the withdrawal, with no feasible successor on one link | route kept through the flap |
| `reorder` | sends sequenced packets out of order | out-of-order ones dropped and sent again by it (5.2) | late copies dropped as out of order; every route stands | every route stands |

Differs from the RFC: FRR on `bad_checksum`, FRR on `bad_version`, FRR on `unknown_vrid`, FRR on `bad_tlv_length`, FRR on `auth_mismatch`, FRR on `out_of_order`, FRR on `not_in_cr_mode`.
