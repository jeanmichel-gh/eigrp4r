# The fault catalog and behaviours

`EIGRP::Fault` (`eigrp/fault.rb`) is the catalog of crafted packets
(routescope `docs/design/protocol-conventions.md`, part 3, and
`docs/design/eigrp.md`, "EIGRP::Fault and EIGRP::Behaviour"). Each
entry is one packet from a peer to a receiver whose neighbor it is. All
but the one wrong thing is what a correct peer sends, so each entry
makes one `EIGRP::Validation` finding, the one it is named for. There
is one entry for each finding.

## Using it

```ruby
EIGRP::Fault.build(:bad_version, as: 100)   # the Packet; for :truncated, its octets
EIGRP::Fault.wire(:bad_version, as: 100)    # its octets
EIGRP::Fault.before(:duplicate, as: 100)    # the Packets the peer sends first
EIGRP::Fault.context(:duplicate, as: 100)   # what Validation.check is told
EIGRP::Fault.expect(:duplicate)             # => :discard_and_ack
```

The peer's INIT UPDATE is sequence 1, and an entry's own packets go on
from 2. An UPDATE carries one internal route, 198.51.100.0/24, or
203.0.113.0/24 where an entry needs a second.

## The catalog

The state is the peer's at the receiver: `up`, after the INIT exchange
of Figure 9, or `pending`, after its HELLO and before its INIT. What
RFC 7868 expects is the finding's action under the `:rfc` policy
(`docs/transport.md`). `:record` is where the RFC gives the receiver
no action: the packet is taken, and the fault matrix records what each
receiver does.

| Entry | What the peer sends | State | RFC 7868 expects | Section |
| --- | --- | --- | --- | --- |
| `truncated` | a packet of 12 octets, under the 20-octet header | up | `:discard` | 6.5 |
| `bad_checksum` | a HELLO whose checksum is not the one its octets call for | up | `:discard` | 6.5 |
| `bad_version` | a HELLO of header version 3 | up | `:discard` | 6.5 |
| `unknown_vrid` | a HELLO for virtual router 0x8000, the Unicast Service Family | up | `:discard` | 6.5 |
| `as_mismatch` | a HELLO for another autonomous system | up | `:ignore` | 6.5 |
| `bad_tlv_length` | an UPDATE whose last TLV, of Length 40, ends after 4 of its octets | up | `:discard` | 6.6 |
| `auth_mismatch` | an UPDATE with an MD5 authentication TLV, to a receiver that uses none | up | `:discard` | 6.7.2 |
| `source_not_link_local` | a HELLO from 2001:db8::2, an IPv6 address that is not link-local | up | `:discard` | 6.1 |
| `k_value_mismatch` | a HELLO with K-values 1 1 1 0 0 0, not 1 0 1 0 0 0 | up | `:no_adjacency` | 5.3.2 |
| `ack_on_multicast` | a multicast UPDATE with acknowledgment 7 | up, multicast | `:record` | 5.2 |
| `duplicate` | the same UPDATE again, under the number already taken | up, after UPDATE 2 | `:discard_and_ack` | 5.2 |
| `sequence_reused` | an UPDATE for another route, under the number already taken | up, after UPDATE 2 | `:record` | 5.2, 6.5 |
| `out_of_order` | UPDATE 2 after UPDATE 3 | up, after UPDATE 3 | `:drop` | 5.2 |
| `update_from_pending` | an UPDATE before the peer has sent its INIT | pending | `:record` | 5.3.4, 5.3.5 |
| `not_in_cr_mode` | an UPDATE with the CR-Flag, to a receiver not in CR-Mode | up | `:drop` | 5.2, 6.5 |

## Behaviours

`EIGRP::Behaviour` (`eigrp/behaviour.rb`) is a neighbor that misbehaves
over time, which no single packet shows. It is a correct `EIGRP::Router`,
and its script changes what it sends: the packets its `Transport` puts
on the wire, or the replies its DUAL makes. It answers the calls a
Router does, so `test/support/wire.rb` runs it beside ours, and
`eigrp4r-sim` will in step 6.

```ruby
EIGRP::Behaviour.new(:no_reply, scheduler:, as: 100,
                     interfaces: { 'e0' => { address: '10.0.1.2' } }, output: ->(event) { ... }).start
```

| Script | What the neighbor does | What RFC 7868 expects of us | Section |
| --- | --- | --- | --- |
| `silent` | stops sending | the neighbor goes at hold time, DUAL is told | 5.3.1 |
| `no_ack` | never acknowledges | 16 transmissions in all, the first send included (one send and 15 retransmissions), each RTO at most 5 s: the last at 75 s, the reset at 80 s | 5.2 |
| `no_reply` | acknowledges a QUERY and never replies | the acknowledgment clears nothing; SIA-QUERY at half the SIA time, then stuck in active | 4.4.1 |
| `sia_reply` | answers every SIA-QUERY with SIA-REPLY and never with REPLY | each SIA-REPLY extends the ACTIVE timer by a half-interval; after the third, stuck in active | 4.4.1.1 |
| `k_mismatch` | sends other K-values | no adjacency | 5.3.2 |
| `skip_init` | sends routes before the INIT exchange ends | nothing sent to it until it acknowledges | 5.3.5 |
| `flap` | withdraws and gives back a route | the route goes Active only when no feasible successor remains | 3.2 |
| `reorder` | sends sequenced packets out of order | out-of-order ones dropped and sent again by it | 5.2 |

- `silent`, `no_ack`, `flap` and `reorder` act `after` seconds, 1 by
  default, from the neighbor's first adjacency up.
- `no_ack` drops its ACKs and sends its other packets with
  acknowledgment 0. A packet it never acknowledges goes 16 times in
  all, the first send included: one send and 15 retransmissions
  (`docs/transport.md`, `retries`). With the RTO at its 5 s cap, the
  last goes at 75 s and the neighbor is reset at 80 s. 5.2's "This
  retransmission for each packet is tried 16 times" can also be read as
  16 retransmissions after the first send: 17 in all, and the reset at
  85 s. Cisco's technote 118974 says both "retransmitted at least 16
  times" and "sent this same packet 16 times", so its 80 s does not
  settle it; counting the copies of one sequence number in a capture of
  a Cisco router would, and none is in the labs.
- `no_reply` drops every REPLY and SIA-REPLY its DUAL makes; its
  `Transport` still acknowledges the QUERY.
- `sia_reply` drops them too, and answers each SIA-QUERY with an
  SIA-REPLY of its own, for the same routes, with the ACTIVE flag.
- `k_mismatch` runs with K-values 1 1 1 0 0 0.
- `skip_init` acknowledges nothing for `hold` seconds, 5 by default.
  Our INIT waits, while its own INIT is acknowledged by us, so it comes
  up on its side and sends its routes to a neighbor still pending.
- `flap` takes its first connected network away and gives it back,
  every `period` seconds, 3 by default.
- `reorder` follows each new sequenced packet with a late copy of the
  one before it, as if the network had held it back.

Each act is an `EIGRP::Behaviour::Acted` event, beside the Router's own.

## Held by the tests

- `test/unit/fault_test.rb`: each entry, in its context, makes the one
  finding it is named for, with that finding's action and section, and
  the peer's correct packets make none.
- `test/functional/faults_test.rb`: each entry sent to our own
  `EIGRP::Router` on a manual clock, under each receive policy: the
  verdict its events show, and what the action does besides. A
  discarded or dropped packet is not delivered, nor acknowledged; a
  duplicate is acknowledged again; a K-value mismatch takes the
  neighbor down; a recorded packet is delivered, and its route
  installed. The routes of a pending neighbor's UPDATE are installed
  only once it is up (5.3.6).
  `auth_mismatch` is not sent there: `Transport` checks no
  authentication until step 7.
  `eigrp4r-sim` sends each entry on the wire (`docs/sim.md`, "Faults"),
  and `docs/fault-matrix.md` shows what eigrp4rd does with each, and
  with each behaviour;
  `test/functional/sim_test.rb` sends each through it to eigrp4rd's
  Core.
- `test/functional/behaviours_test.rb`: each behaviour beside our
  `Router` on `test/support/wire.rb`. Silent, the neighbor goes 15 s
  after its last packet. An UPDATE never acknowledged goes 16 times in
  all, the first send included, and the neighbor is reset within 80 s. With no REPLY, an SIA-QUERY at
  half the active time and stuck at the whole; with SIA-REPLYs, three
  SIA-QUERYs and stuck at twice it. Other K-values form no adjacency.
  Routes sent before the INIT exchange ends wait until the neighbor is
  up, and it gets nothing but our INIT until then. A flapping route
  moves to the feasible successor and back with no Active state; with
  none, we go Active when queried and the route comes back. Late copies
  are dropped as out of order, and every route stands.

Step 6 sends the same entries over the wire, through `eigrp4r-sim`, to
`eigrp4rd`, for the fault matrix.
