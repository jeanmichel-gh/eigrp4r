# Building objects

How to build, read and check EIGRP packets with eigrp4r. It follows
bgp4r's and bfd4r's guides of the same name.
`test/unit/docs/building_objects_test.rb` runs every example here and
checks each `# =>` result, and checks that the list of classes below is
the list in the code.

## The classes

Every class that encodes a packet or a TLV:

- `EIGRP::Packet`
- `EIGRP::TLV::Unknown`
- `EIGRP::TLV::Parameter`
- `EIGRP::TLV::Authentication`
- `EIGRP::TLV::Sequence`
- `EIGRP::TLV::SoftwareVersion`
- `EIGRP::TLV::MulticastSequence`
- `EIGRP::TLV::TidList`
- `EIGRP::TLV::Ipv4Internal`
- `EIGRP::TLV::Ipv4External`
- `EIGRP::TLV::Ipv4Community`
- `EIGRP::TLV::Ipv6Internal`
- `EIGRP::TLV::Ipv6External`
- `EIGRP::TLV::Ipv6Community`
- `EIGRP::TLV::MpInternal`
- `EIGRP::TLV::MpExternal`

`EIGRP::Packet` is the header of RFC 7868 6.5 and its TLVs. The TLVs are
found by type through `EIGRP::TLV.new`: the generic ones of 6.7, the
classic route TLVs of 6.8 and the multiprotocol ones of 6.9, with the
wide metric. A type no class reads, or a value its class cannot read
whole, is kept as `EIGRP::TLV::Unknown` with its octets.

## Four ways in

Each class is built from field values, a hash, its wire bytes or
another instance. All four give the same object, and the same `encode`
is the measure.

```ruby
hello = EIGRP::Packet.new(opcode: :hello, as: 100,
                          tlvs: [{ type: :parameter, k: [1, 0, 1, 0, 0, 0], hold_time: 15 }])
hello.to_shex   # => "0205fb7a0000000000000000000000000000006400" + "01000c010001000000000f"
EIGRP::Packet.new(hello.to_hash) == hello   # => true
EIGRP::Packet.new(hello.encode) == hello    # => true
EIGRP::Packet.new(hello) == hello           # => true
```

A String is always wire bytes. Opcodes, flags, TLV types, external
protocols and route flags take the RFC's names, or their numbers.

```ruby
EIGRP::Packet.new(opcode: 5, as: 100) == EIGRP::Packet.new(opcode: :hello, as: 100)   # => true
```

## Shown in a capture

`to_capture(offset)` gives a packet's, or a TLV's, fields for
routescope's packet pane, each with its offset in the frame and its
length, what the wire holds and the text shown (`docs/capture.md`).
Every bit of `encode` belongs to exactly one field, and the fields
follow the octets even when a Length field lies.

```ruby
EIGRP::TLV.new(type: :multicast_sequence, sequence: 9).to_capture(20)
# => {name: "Next Multicast Sequence TLV", offset: 20, length: 8, show: "Multicast Sequence TLV (0x0005), length: 8, sequence: 9",
#     children: [{name: "type", offset: 20, length: 2, value: 5, show: "0x0005 multicast_sequence"},
#                {name: "length", offset: 22, length: 2, value: 8, show: "8"},
#                {name: "sequence", offset: 24, length: 4, value: 9, show: "9"}]}
```

## Reading

`to_hash` gives back what built the object. A field at its default is
left out, but for the opcode, the AS and a few in each TLV. `to_s` is
tcpdump's line where tcpdump has one.

```ruby
hello.to_hash   # => { opcode: :hello, as: 100, tlvs: [{ type: :parameter, k: [1, 0, 1, 0, 0, 0], hold_time: 15 }] }
hello.to_s      # => "EIGRP v2, opcode: Hello (5), chksum: 0xfb7a, Flags: [none], seq: 0x00000000, ack: 0x00000000, VRID: 0, AS: 100, length: 12"
hello.tlv(:parameter).hold_time   # => 15
```

A route, as FRR's eigrpd 10.7.1 sends a connected /32 on a 100 Mb/s
interface. Delay and bandwidth are the scaled values of 6.8.2: delay 10
(tens of microseconds) times 256, and 2,560,000,000 over 100,000 kb/s.

```ruby
route = EIGRP::TLV.new(type: :ipv4_internal, delay: 2560, bandwidth: 25_600, prefix: '192.0.2.1/32')
route.to_shex   # => "0102001d000000000000" + "0a00000064000005dc00ff01000020c0000201"
route.prefix    # => "192.0.2.1/32"
route[:mtu]     # => 1500
update = EIGRP::Packet.new(opcode: :update, flags: [:eot], sequence: 2, ack: 1, as: 100, tlvs: [route])
update.eot?     # => true
```

## Building is never validated

eigrp4r is for negative tests. Any version, opcode, flag, sequence,
checksum or length goes out as asked. The checksum and every length are
worked out unless given, so a packet that lies is one field away.

```ruby
liar = EIGRP::Packet.new(opcode: :update, as: 100, checksum: 0xdead)
liar.checksum_ok?   # => false
EIGRP::Packet.new(liar.encode).to_hash[:checksum]   # => 0xdead
EIGRP::TLV::Parameter.new(length: 99).encode.unpack('nn')   # => [1, 99]
```

Only what cannot be represented at all is refused, such as an AS over
65,535, since sending another value in its place would be silent.

So a length the codec works out must fit its field, or `encode` raises.
A length given is sent as given:

```ruby
big = EIGRP::TLV.new(type: 0x0999, value: "\x00".b * 65_532)
(big.encode rescue $!.message[/\A\w+ would be \d+/])   # => "Length would be 65536"
EIGRP::TLV.new(type: 0x0999, value: "\x00".b * 65_532, length: 3).encode.unpack1('@2n')   # => 3
```

The same holds for Auth Length, TID Length, Community Length, a
Sequence TLV's Address Length and the multiprotocol Offset, which
counts 16-bit words: odd extended octets have no Offset to work out.

## Keep what you cannot read

A TLV of a type no class reads is kept, and goes out the same: RFC
7868 6.6 has a receiver skip what it does not recognise. A TLV whose
Length does not fit its type is kept too, with its reason, and the
octets after the last whole TLV are the packet's trailer.

```ruby
odd = EIGRP::Packet.new(hello.encode + ['09990005ab0001'].pack('H*'))
odd.tlvs.last.to_hash   # => { type: 0x0999, value: "\xab".b }
odd.trailer             # => "\x00\x01".b
short = EIGRP::TLV.new(['0001000a010001000000'].pack('H*'))
[short.class, short.reason]   # => [EIGRP::TLV::Unknown, :layout]
```

A TLV read alone, or copied, is the octets its Length gives, and keeps
any after them as its trailer, written back by `encode`. A packet hands
each TLV only its Length's octets, so a TLV in a packet has none.

```ruby
more = EIGRP::TLV::MulticastSequence.new(sequence: 7).encode + "\xab\xcd".b
seq = EIGRP::TLV::MulticastSequence.new(more)
[seq.sequence, seq.trailer]   # => [7, "\xab\xcd".b]
seq.encode == more            # => true
seq.to_hash[:trailer]         # => "\xab\xcd".b
```

A TLV read alone, or copied, is the octets its Length gives, and keeps
any after them as its trailer, written back by `encode`. A packet hands
each TLV only its Length's octets, so a TLV in a packet has none.

```ruby
more = EIGRP::TLV::MulticastSequence.new(sequence: 7).encode + "\xab\xcd".b
seq = EIGRP::TLV::MulticastSequence.new(more)
[seq.sequence, seq.trailer]   # => [7, "\xab\xcd".b]
seq.encode == more            # => true
seq.to_hash[:trailer]         # => "\xab\xcd".b
```

## Checking what was received

`EIGRP::Validation` holds every receive rule, each with its section and
the action RFC 7868 asks for. It runs on what was received, never on
what is built. A rule that needs what only the receiver knows is
checked when it is given.

```ruby
EIGRP::Validation.check(liar).map(&:name)   # => [:bad_checksum]
EIGRP::Validation.check(hello, as: 7).map(&:to_s)   # => ["as_mismatch: AS 100, not 7 (RFC 7868 6.5) (ignore)"]
EIGRP::Validation.decide(hello, as: 7)   # => :ignore
```

A multicast packet must carry acknowledgment 0 (5.2). The RFC gives the
receiver no action, so `:rfc` and `:lenient` record it and take the
packet, and `:strict` discards it. FRR's eigrpd 10.7.1 sends such
UPDATEs.

```ruby
acked = EIGRP::Packet.new(opcode: :update, sequence: 2, ack: 2, as: 100)
EIGRP::Validation.decide(acked, multicast: true)                     # => :accept
EIGRP::Validation.decide(acked, multicast: true, policy: :strict)    # => :discard
```
