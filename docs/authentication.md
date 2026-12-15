# Authentication

RFC 7868 6.7.2: an AUTHENTICATION_TYPE TLV "may be used in any EIGRP
packet", type 2 MD5 (6.7.2.1) and type 3 HMAC-SHA-256 (6.7.2.2), and
"Routers receiving a mismatch in authentication shall discard the
packet". It does not say what a digest covers. `EIGRP::Auth`
(`eigrp/auth.rb`) computes FRR's, the only ones seen on a wire.

## Configuring it

Per interface, in eigrp4rd's file and in eigrp4r-sim's:

```yaml
interfaces:
  eth1:
    address: 10.0.1.1/24
    authentication: { mode: md5, key: secret }          # key_id 1
  eth2:
    address: 10.0.2.1/24
    authentication: { mode: hmac-sha-256, key: secret }  # key_id 0
```

`key_id` defaults to what FRR sends: its key chain's index, 1 here,
with MD5, and 0 with HMAC-SHA-256. A change applies from the next
packet on, through `config.*` or SIGHUP; a neighbor whose key no longer
checks goes at its Hold Time. `show.interfaces` gives the mode, never
the key. `show.configuration` and `config.compare` give the key only to
a caller that may change the configuration (root and eigrp4rd's own
user, by the socket's peer credentials), so it can edit the file and
send it back; to any other caller, and in the commit event every
subscriber gets, the key reads `<redacted>`, and a line that changes it
still shows. A file refused names no key. In eigrp4r-sim the neighbor signs and checks; a
fault's octets go as the catalog builds them, unsigned.

On an interface with authentication, every packet we send is signed,
and a packet received that is unsigned, of the other type, or whose
digest does not check, is discarded with the finding `auth_mismatch`.
On an interface without it, a packet that carries an authentication TLV
is discarded the same way (the fault `auth_mismatch`).

## The digests

The TLV is the packet's first, at octet 20, as FRR writes and reads it:
Auth Type and Auth Length (two octets each), Key ID and Key Sequence
(four each), eight octets of pad, then the digest, at octet 44. The
digest is computed with the checksum and the digest zero, then the
checksum over the packet with the digest in. From FRR's
`eigrp_packet.c`, the same in 10.5.1 and 10.7.1 for MD5:

| Mode | Packet | Digest of |
| --- | --- | --- |
| MD5 | HELLO, an acknowledgment too | octets 0 to 43, then the key, padded with zeros to 16 octets |
| MD5 | UPDATE with the INIT-Flag | octets 0 to 39, with no key |
| MD5 | every other packet | as a HELLO, then octets 60 up to 20 octets before the end |
| HMAC-SHA-256 | every packet | the whole packet, keyed with a line feed, the key, and the sender's address in dotted decimal (10.7.1) |

What FRR's MD5 leaves out, held by `test/unit/auth_test.rb`:

- a HELLO's other TLVs, its K-values among them, however long it is;
- in an INIT, the key: an INIT checks with any key;
- the last 20 octets of every other packet. We do not know why.

A key longer than 16 octets is hashed whole, with no pad.

## What FRR does

Measured on ospflab, 2026-12-14, with FRR 10.5.1 (Ubuntu's package,
natively) and 10.7.1 (`quay.io/frrouting/frr:10.7.1`), key "secret":

| | 10.5.1 | 10.7.1 |
| --- | --- | --- |
| MD5, what it signs | every packet | every packet |
| MD5, what it checks | drops every signed HELLO: it reads the Auth Type in host order (2 reads 0x0200), silently | refuses every MD5 HELLO, "eigrp_check_md5 checksum mismatch": the check reads from the IP header, not the EIGRP header; its own HELLOs too, so two FRR routers form no neighbor |
| HMAC-SHA-256, what it signs | its HELLOs, with a digest of the packet's first two octets keyed with a pointer: none checks | its HELLOs only; the INIT, UPDATEs and the rest go unsigned |
| HMAC-SHA-256, what it checks | drops every signed HELLO, as with MD5 | nothing: the check returns true |
| Either mode | takes a HELLO with no authentication TLV | the same |
| Either mode | checks no packet but a HELLO | the same |

FRR's eigrpd sources were read at the tags `frr-10.5.1` and `frr-10.7.1`
(`eigrpd/eigrp_packet.c`, `eigrp_hello.c`).

Every packet FRR 10.5.1 signed with MD5, and 10.7.1 in either mode,
checks with `EIGRP::Auth` and its key, and signed again gives FRR's
octets back. Each fails with another key but an MD5 INIT, whose digest
has no key, so it checks with any: `test/fixtures/frr-md5.pcap`, `frr-md5-up.pcap`,
`frr-10.5.1-md5-up.pcap` and `frr-hmac-sha-256.pcap`
(`test/unit/auth_test.rb`). `frr-10.5.1-hmac-sha-256.pcap` holds
10.5.1's HELLOs, none of which checks.

So against FRR authentication is confirmed one way: we check what FRR
signs, and sign as FRR does. FRR accepting what we sign stays
unverified, since neither release tested, 10.5.1 and 10.7.1, checks a
digest it could accept.

## With FRR, what happens

`test/interop/auth_test.rb`, root, against each release:

- **MD5, the same key.** eigrp4rd takes FRR's HELLOs, and holds FRR
  pending; FRR takes none of ours. No adjacency.
- **HMAC-SHA-256, the same key.** With 10.7.1, eigrp4rd takes FRR's
  HELLOs and discards its unsigned INIT and UPDATEs, as 6.7.2 asks (the
  owner's decision, 2026-12-14): FRR stays pending, and no adjacency
  comes up. With 10.5.1, none of FRR's HELLOs checks.
- **Another key.** eigrp4rd discards every packet FRR sends.

Two eigrp4rd with the same key come up in either mode and each installs
the other's routes; with another key neither hears the other.

## Not here

- Key chains with lifetimes and rollover: one key per interface.
- The Key Sequence: we send 0, as FRR does, and do not check it. FRR
  10.7.1 refuses an MD5 HELLO whose Key Sequence is below the last one
  it took; RFC 7868 says nothing of it.
- A peer that checks our digests: none was found to run.
