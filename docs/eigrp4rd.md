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

Built so far, as steps 4a and 4b of `eigrp.md`: the file, the sockets,
the loop, the API and its events, and the routes in the kernel. Later
topics of step 4: `config.*`, `eigrp4r capture`, and the gates against
FRR's `eigrpd`.

## The file

YAML. An unknown key is refused by name, and so is one a later step
builds (`authentication`, `redistribute`, `neighbors`), with the step
that builds it.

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
| `show.topology` | `prefix` | per destination: state, origin (Figure 1's oij while Active), FD, successors, each path's RD, CD and whether it is feasible, the replies awaited |
| `show.neighbors` | `address` | address, interface, state (pending or up), hold time left, uptime, SRTT, RTO, queue, last sequence |
| `show.interfaces` | | address, bandwidth, delay, MTU, passive, hello and hold, neighbors, packets awaiting acknowledgment |
| `show.routes` | | the next hops DUAL installs, a route that is Active with none; whether each is in the kernel, why not, and the kernel's own next hops for it |
| `show.configuration` | | the file as running |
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
| `config` | the file changed (with `config.*`, not built yet) |
| `overflow` | a reader too slow, or asking since a sequence no longer kept |

A neighbor's event comes before what DUAL makes of it, so the stream
shows a neighbor go down, then its routes move.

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
