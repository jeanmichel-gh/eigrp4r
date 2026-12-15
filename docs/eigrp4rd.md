# eigrp4rd and eigrp4r-cli

`eigrp4rd` runs `EIGRP::Router` (`docs/dual.md`, `docs/transport.md`)
on real interfaces: one raw socket for protocol 88 on each interface
that is not passive, a loop that owns the protocol state, and an API of
JSON lines on a Unix socket. `eigrp4r-cli` is the API from a shell.

```sh
sudo ip netns exec r1 exe/eigrp4rd -f r1.yml
sudo ip netns exec r1 exe/eigrp4r-cli show.topology --pretty
```

One `eigrp4rd` runs per network namespace. A second one finds the
namespace's lock held (`@eigrp4r-proto-88`) and exits with status 1.

Built so far, as steps 4a to 4c of `eigrp.md`: the file, the sockets,
the loop, the API and its events, the routes in the kernel, and
`config.*` with SIGHUP. Later topics of step 4: `eigrp4r capture`, and
the gates against FRR's `eigrpd`.

## The file

YAML. An unknown key is refused by name, and so is one a later step
builds (`redistribute`, `neighbors`), with the step that builds it.
`authentication` goes under an interface (`docs/authentication.md`).

```yaml
as: 100
hello_interval: 1
interfaces:
  eth1: { address: 10.0.1.1/24 }
  eth2: { address: 10.0.2.1/24, bandwidth: 10000, delay: 100 }
  lo:   { address: 192.0.2.1/32, passive: true }
```

| Key | Default | |
| --- | --- | --- |
| `as` | needed | the autonomous system, 1 to 65535 |
| `interfaces` | needed | name to its settings, below |
| `k` | `[1, 0, 1, 0, 0, 0]` | K1 to K6 |
| `hello_interval` | 5 | seconds |
| `hold_time` | 15 | seconds, the Hold Time advertised |
| `sia_time` | 180 | seconds, the active time of 4.4.1 |
| `max_paths` | 4 | equal-cost successors installed, 1 to 32 |
| `kernel_metric` | 90 | the kernel's priority for our routes; below rip4rd's 120, so a node running both prefers EIGRP |
| `socket` | `@eigrp4rd` | the API's socket; `@` is the abstract namespace |

Each interface:

| Key | Default | |
| --- | --- | --- |
| `address` | needed | the interface's address with its length, as `10.0.1.1/24` |
| `bandwidth` | 100000 | kb/s |
| `delay` | 10 | tens of microseconds |
| `mtu` | 1500 | octets |
| `passive` | false | no socket and no neighbors; its subnet is still advertised |
| `authentication` | none | `mode`, `md5` or `hmac-sha-256`, and `key`, with `key_id`, 1 for MD5 and 0 for HMAC-SHA-256 by default: every packet sent is signed, and one received that does not check is discarded (`docs/authentication.md`). Without it, a packet that carries an authentication TLV is discarded |

Each interface's subnet is advertised as connected. The addresses are
the kernel's: `eigrp4rd` does not set them.

## Its API

One JSON object per line, each way, as bgp4rd's and ldp4rd's:

```
-> {"id":1,"method":"show.topology","params":{"prefix":"192.0.2.2/32"}}
<- {"id":1,"result":[{"prefix":"192.0.2.2/32","state":"passive","fd":30720,...}]}
```

| Method | Params | Answers |
| --- | --- | --- |
| `api.info` | | the version, the methods and the event kinds |
| `show.topology` | `prefix` | per destination: state, origin (Figure 1's oij while Active), FD, successors, each path's RD, CD and whether it is feasible, with its vector as received (`reported`) and one hop further (`computed`), the replies awaited |
| `show.neighbors` | `address` | address, interface, state (pending or up), hold time left, uptime, SRTT, RTO, queue, last sequence |
| `show.interfaces` | | address, bandwidth, delay, MTU, passive, the authentication mode (never the key), hello and hold, neighbors, packets awaiting acknowledgment |
| `show.routes` | | the next hops DUAL installs, a route that is Active with none; whether each is in the kernel, why not, and the kernel's own next hops for it |
| `show.configuration` | `format`, `candidate` | the running file, or with `candidate` true the candidate; YAML, or set lines with `format` `set`. An authentication key reads `<redacted>` to a caller that may not change the configuration |
| `config.changed` | | whether the candidate differs, a boolean |
| `config.compare` | | what the candidate changes, as set and delete lines; an authentication key reads `<redacted>` to a caller that may not change the configuration |
| `config.replace` | `lines` | the candidate, from lines; `errors` |
| `config.load` | `lines` | lines on top of the candidate; `errors` |
| `config.commit` | `check`, `comment` | with `check`, what a commit would do; else does it: `ok`, `errors`, `warnings`, `changes` |
| `config.discard` | | the candidate back to the running file |
| `config.history` | | the commits, newest first: `time`, `comment`, `changes` |
| `config.rollback` | `number` | an older file as the candidate: 0 the running one, 1 the one before the last commit |
| `clear.neighbors` | `address` | resets one neighbor, or all, as the hold time would; for root and eigrp4rd's own user |
| `events.subscribe` | `kinds`, `since` | turns the connection into a stream of events |
| `events.unsubscribe` | | ends the stream |

A reset neighbor goes down with the reason `cleared` and comes back at
its next HELLO; the neighbor sees our INIT as `peer_restart`.

## Events

Each event is in bgp4rd's shape: `seq`, `time`, `level`, `kind`,
`peer` (the neighbor's address), `message` and `data`.

| Kind | When |
| --- | --- |
| `neighbor` | a neighbor pending, up, or down with its reason |
| `route` | a transition of the FSM, and the next hops installed; Passive to Passive is at debug |
| `dual` | a QUERY, REPLY, SIA-QUERY or SIA-REPLY sent, and a neighbor reset for being stuck in active |
| `finding` | what `Validation` found in a packet, dropped or taken |
| `config` | a commit: its changes, its comment and its warnings |
| `overflow` | a reader too slow, or asking since a sequence no longer kept |

A neighbor's event comes before what DUAL makes of it, so the stream
shows a neighbor go down, then its routes move.

## Its configuration while it runs

`config.*` keeps a candidate beside the running file, in the nine
shapes of bgp4rd's (bgp4r `docs/daemon.md`), which routescope's Config
pane reads. The candidate is edited as set lines, bgp4rd's grammar
(`EIGRP::Daemon::SetLines`):

```
set as 100
set k 1
set k 0
set interfaces e0 address 10.0.12.1/24
set interfaces e0 delay 20
delete interfaces e1
```

- `set PATH... VALUE` and `delete PATH...`; a value with whitespace,
  or empty, is quoted; a `#` comment and a blank line are ignored.
- `{}` is a mapping with nothing in it, `[]` an empty list.
- A value's type comes from its token: `true` and `false`, an integer,
  a decimal, else a string.
- The first `set` to a path in one call replaces what was there, and
  the rest collect: `k` is its six lines, in order.

A commit sorts what changed, comparing the two files as `eigrp4rd`
reads them, defaults filled in, so a default written out is no change:

| Class | Keys | What a commit does |
| --- | --- | --- |
| live | an interface's `bandwidth`, `delay` and `mtu`; `hello_interval`, `hold_time`, `sia_time`, `kernel_metric` | DUAL takes the link's new cost; HELLOs take the new interval and Hold Time from the next one, and a neighbor reads the Hold Time from each; a destination takes the new active time when it next goes Active; each route is added at the new kernel metric, then deleted at the old. No neighbor is reset |
| reset | `as`, `k`, `max_paths` | every neighbor is told goodbye and reset with the reason `config`, a new router takes the file, and our routes are out of the kernel until they are learned again; `warnings` says so, and a check says so before |
| restart | `socket`; an interface added, removed, given another address, or made passive or not | refused, each named with its reason in `errors`; the running file stays. The raw sockets and the API's socket are opened once, at start |

`config.history` keeps the last 20 commits, and `config.rollback` the
files before them. Writing methods (`config.replace`, `config.load`,
`config.commit`, `config.discard`, `config.rollback`) are for root and
`eigrp4rd`'s own user, as `clear.neighbors` is.

**SIGHUP is a reload**: the file read again, as `config.replace` then
`config.commit` with the comment `SIGHUP`, so a reload is what a
console's commit is. One the commit refuses is logged, and the running
file stays.

`test/interop/config_test.rb` holds both on Linux, as root: a commit
through `eigrp4r-cli` and two HUPs, one refused.

## The kernel

What DUAL installs goes into the kernel's main table with protocol 192,
which the kernel names `eigrp` (`/etc/iproute2/rt_protos`), at the
priority `kernel_metric`, through `EIGRP::Daemon::Kernel` and its
`Netlink`, the IPv4 half of ospfv2's `Fib::Netlink`.

- `eigrp4rd` reads, replaces and deletes only routes with protocol 192.
  A route of another protocol to the same prefix stays, whatever it is.
- A new route goes in with `NLM_F_EXCL`. When another protocol has a
  route to the prefix at our metric, the kernel refuses ours: that
  route stays, ours is not in, `show.routes` says why, a `route` event
  at warn says so once, and the route is tried again at the next
  packet or timer, a HELLO's at most (`hello_interval`). A
  route of another protocol at another metric is beside ours, and the
  lower metric forwards: RIP's at 120 stays under EIGRP's at 90.
- Changes go first, each a replace of a route already ours, so traffic
  never sees a hole; deletes go last.
- A route that is Active has no next hop, and is out of the kernel
  until it is Passive again (`eigrp.md`, "The kernel while a route is
  Active"). A connected subnet is the kernel's own already.
- At start `eigrp4rd` deletes the protocol 192 routes an `eigrp4rd`
  before it left; at stop it deletes its own.
- A protocol number the kernel or another router of a lab uses (the
  kernel's 0 to 4, zebra, BIRD, BGP, IS-IS, OSPF, RIP, `ospfd`'s 89 and
  `ldp4rd`'s 193) is refused.

`test/interop/kernel_test.rb` holds these on Linux, as root, with a
static route and a RIP route to prefixes `eigrp4rd` learns.

## The loop

`EIGRP::Daemon::Runner` owns the `Core` on one thread. The sockets'
threads and the API push work to it; it waits on its queue until the
next timer and runs what came and what is due. `Core` is the whole
daemon without sockets or threads, so the unit tests run it on a manual
clock (`test/support/core_pair.rb`).
