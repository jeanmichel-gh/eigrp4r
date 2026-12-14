# The fault catalog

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

Step 6 sends the same entries over the wire, through `eigrp4r-sim`, to
`eigrp4rd`, for the fault matrix.
