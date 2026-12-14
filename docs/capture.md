# eigrp4r capture

EIGRP packets captured next to a router and dissected, one JSON line
each, for routescope's packet pane: the conventions' part 9, and
routescope's `docs/design/eigrp.md`, "The daemon". It is
`bfd4r-capture`, with EIGRP on IP protocol 88 in place of BFD on UDP.

```sh
eigrp4r capture -i eth0                  # tcpdump on eth0
eigrp4r capture -r capture.pcap -c 10    # a pcap file, the first 10 packets
eigrp4r capture -r - < capture.pcap      # a pcap stream on stdin
```

| Option | What |
| --- | --- |
| `-i IFACE` | where tcpdump captures, `eth0` by default |
| `-r FILE` | a pcap file, or `-` for stdin, in place of tcpdump |
| `-f EXPR` | tcpdump's filter, IP protocol 88 by default, tagged too (below) |
| `-c N` | stop after N packets |

A first word `capture` is dropped, since routescope runs every capture
image as `IMAGE capture -i IFACE`.

## What it prints

```json
{"capture":{"interface":null,"file":"test/fixtures/frr-plain.pcap","link":"ethernet","filter":"ip proto 88 or ip6 proto 88 or (vlan and (ip proto 88 or ip6 proto 88 or (vlan and (ip proto 88 or ip6 proto 88))))","unit":"frame"}}
{"packet":{"seq":1,"time":"2026-12-14T03:46:10.716398Z","length":74,"hex":"01005e00000ade99…","summary":"EIGRP v2, opcode: Hello (5), chksum: 0xf065, Flags: [none], seq: 0x00000000, ack: 0x00000000, VRID: 0, AS: 100, length: 20","fields":[…],"errors":[]}}
```

An error is one line, `{"error": "..."}`, and the exit status is 1.

- `fields` are the layers with their offsets in the frame: Ethernet
  (with VLAN tags) or Linux cooked, IPv4 or IPv6, then the EIGRP packet
  from `Packet#to_capture`: the header, each TLV with its type, length
  and value's fields, and any trailer (`docs/building-objects.md`).
  Every bit of the frame belongs to exactly one field, which the tests
  hold on FRR's captures and on every object of the to_hash catalog.
- `summary` is `Packet#to_s`, tcpdump's line.
- `errors` are `EIGRP::Validation`'s findings on the packet, as
  received from its source to its destination, so the pane shows what
  `eigrp4rd` would drop or only record: in `test/fixtures/frr-plain.pcap`,
  FRR's multicast UPDATE with an acknowledgment (`docs/interop.md`).
  Findings that need a neighbor's state, such as sequence numbers, are
  not checked here.

## The filter, tagged frames and `any`

On an interface the filter takes IP protocol 88 untagged, under one
VLAN tag and under QinQ's two, as `bfd4r-capture` measured for its
ports: a test of the protocol alone reads the EtherType at octet 12, so
it would drop a frame whose tag is written in the frame.

On `-i any`, tcpdump is asked for Linux cooked v1 (`-y LINUX_SLL`,
link type 113), which the reader takes. v1 refuses `vlan`, so the
filter there is protocol 88 `or not (ip or ip6)`, and only EIGRP is
printed, counted by `seq`. With `-f`, every frame is.

`test/interop/capture_test.rb` captures live between two `eigrp4rd`,
on their link and on `any`, as root.

## The image

Not built yet. It comes with routescope's integration of EIGRP, as
`ldp4r-capture` came with LDP's.
