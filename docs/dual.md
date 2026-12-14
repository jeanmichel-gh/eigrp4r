# DUAL: the topology table and the finite state machine

`EIGRP::Dual` is RFC 7868 section 3 for one router, per destination: the
topology table, the Feasibility Condition, the finite state machine of
3.5 and the active time of 4.4.1. `EIGRP::Metric` is the classic metric
of 5.6.1. `EIGRP::Router` wires `Dual` to `EIGRP::Transport`
(`docs/transport.md`). None has a socket, a thread or a clock of its
own: timers go on the `Runtime::Scheduler` it is given, and what it does
goes out as events.

## The metric

A route TLV carries the vector scaled already (6.8.2): the delay is the
sum of delays in tens of microseconds times 256, and the bandwidth is
256 times 10^7 over the slowest link in kbps. So 5.6.1.1's composite,
with the default K-values, is the bandwidth plus the delay:

| Link | Bandwidth | Delay | Composite |
| --- | --- | --- | --- |
| 5.6.1.1's Ethernet, 10 Mbps and 1 ms | 256000 | 25600 | 281600 |
| FRR's connected network, 100 Mbps and 100 us | 25600 | 2560 | 28160 |

The second row is what FRR's eigrpd sent in `test/fixtures/frr-plain.pcap`.
`Metric.link` defaults to it: 100 Mbps and a delay of 10, FastEthernet's
row in 5.6.1.2. One hop further (`Metric#through`) the delays add, and
the slowest bandwidth, the smallest MTU and reliability and the largest
load stay. A delay of 0xFFFFFFFF is unreachable, and its composite is
0xFFFFFFFF. RFC 7868's errata on metrics (5242, 8355) are on the wide
metric, which is not computed yet (routescope `docs/design/eigrp.md`).

## The table

For each destination `Dual` keeps every neighbor's path: the reported
distance (RD, the neighbor's own composite) and the computed distance
(CD, one hop further over our link). It keeps the feasible distance
(FD), the successors and the state, Passive or Active.

- **The Feasibility Condition** (3.3): a path is feasible when its RD is
  below the FD; equal is not enough.
- **The successors** are the feasible paths at the least CD, up to
  `max_paths` (4), sorted by interface and address. No variance.
- **The FD** never grows while Passive. Going Passive by (13) or (15)
  resets it to infinity first.
- **Internal before external** (5.4.1): while an internal path exists,
  only internal paths are used. An internal route that fails the FC of
  an external successor starts a diffusing computation.
- **A pending neighbor** (5.3.6) has its routes kept and left out of
  everything until it is up; then they are taken at once.
- **A neighbor gone** takes its paths with it, and has replied.

## What goes out

- **Poison reverse** (5.4.2): toward the interface of a successor the
  destination is unreachable. That holds for UPDATEs, QUERYs and
  REPLYs.
- **Split horizon on a QUERY** (5.4.2.3): a QUERY from the successor is
  not sent back to it. On an interface it shares with other neighbors,
  they are asked by unicast.
- **A new neighbor** gets the whole table by unicast when it comes up
  (4.1).
- **An UPDATE** goes to an interface only when what it says there
  changed.
- **Messages are batched**: one per opcode and neighbor or interface,
  once a whole packet or event is processed (4.2, 4.3).
- **While Active** no UPDATE or QUERY goes out for the route but the
  QUERY that made it Active (3.5, (7)).

## The kernel

`Install(prefix, next_hops)` is emitted whenever the installed next
hops change. An Active route has none: "a route in the ACTIVE state is
considered unusable" (3.2), so it leaves the kernel until it is Passive
again. A route that keeps a feasible successor never goes Active and
moves in the kernel at once.

## The sixteen transitions

Each is a method of its own, named for what happened, and emits
`Transition(prefix, number, from, to)`. `oij` is Figure 1's QUERY origin
flag: 0, a metric increase while Active; 1, we originated the QUERY; 2,
a QUERY from, or a link increase to, the successor while Active; 3, the
QUERY came from the successor.

| (n) | Method | From | What happens |
| --- | --- | --- | --- |
| (1) | `query_from_other` | Passive | a QUERY from a non-successor, a feasible successor exists: REPLY |
| (2) | `change_with_feasible_successor` | Passive | any other change with a feasible successor: successors again, UPDATE if changed |
| (3) | `query_from_successor` | Passive | a QUERY from the successor, no feasible successor: Active, oij 3, QUERY to all but it |
| (4) | `successor_lost` | Passive | any other change, no feasible successor: Active, oij 1, QUERY to all |
| (5) | `query_from_successor_while_active` | Active | oij 2; its REPLY goes once Passive |
| (6) | `query_from_other_while_active` | Active | REPLY with the distance through the successor as it is now |
| (7) | `change_while_active` | Active | recorded only |
| (8) | `replied` | Active | a REPLY, or the neighbor gone: its flag cleared |
| (9) | `successor_link_after_our_query` | Active, oij 1 | the successor's link failed or grew: as its REPLY, oij 0 |
| (10) | `successor_link_after_its_query` | Active, oij 3 | the same: as its REPLY, oij 2 |
| (11) | `no_feasible_successor_after_change` | Active, oij 0 | all replied, FC not met: QUERY again, oij 1, with the distance through the successor now |
| (12) | `no_feasible_successor_after_its_query` | Active, oij 2 | all replied, FC not met: QUERY again, oij 3, with the distance through the successor now |
| (13) | `all_replied_to_its_query` | Active, oij 3 | Passive, FD reset, REPLY to the old successor |
| (14) | `feasible_after_change` | Active, oij 0 | Passive, FC met |
| (15) | `all_replied_to_our_query` | Active, oij 1 | Passive, FD reset |
| (16) | `feasible_after_its_query` | Active, oij 2 | Passive, FC met, REPLY to the successor |

Two cases Figure 1 does not draw are taken as follows. A QUERY from the
successor while Active with oij 0 is (5) as from oij 1: oij 2 is "a QUERY
from ... the successor during ACTIVE state". Every QUERY received while
Active is answered once the route is Passive, whatever the transition,
so no neighbor waits on us into its own SIA. With no neighbor left to
ask, (11)'s QUERY goes to nobody, and (15) follows.

What an Active route reports, in (6)'s REPLY and in the new QUERY of
(11) and (12), is the distance through its successor as it is then, not
the distance the route went Active with. 3.2 keeps the successor and the
FD while Active and reflects what is learned "only in CDs"; the
successor's CD is one of them. RFC 7868 does not say which distance a
REPLY sent while Active carries. With the one the route went Active
with, the property test (`test/functional/property_test.rb`) found two
Active routers reply each other a distance through a successor that had
already reported the route lost; each then took the other as successor,
a loop, and on other topologies four routers stayed Active, each on its
successor's QUERY, waiting on the next for ever: 2 and 9 of 1000
topologies. With the distance through the successor now, none of 1000.

The route stays Passive only while a neighbor giving the least cost
meets the Feasibility Condition (3.2, 3.3): a successor whose own link
grows, with a cheaper path that fails the FC, takes the route Active
under (4). A QUERY from another neighbor (1) leaves the successor as it
is, and any feasible successor will do.

## The active time

4.4.1, with option (b), Cisco's. The active time is 180 s by default
(`sia_time`); every half of it, for each neighbor still owing a REPLY:

- the first time, an SIA-QUERY;
- after an SIA-REPLY with the ACTIVE flag, another, up to three in all;
- else the neighbor is stuck: `Stuck(neighbor, prefix)` is emitted, and
  `Router` resets its adjacency with `Transport#reset`. Its paths go,
  and it counts as having replied.

So a neighbor that only acknowledges is stuck at 180 s, and one that
answers three SIA-QUERYs with SIA-REPLYs at 360 s. Only a REPLY clears a
neighbor's flag; the transport's acknowledgment and an SIA-REPLY without
ACTIVE extend nothing.

An SIA-QUERY received while Active is answered with an SIA-REPLY with
ACTIVE. One received while Passive is a QUERY (4.4.1.1): a REPLY if a
successor exists, or, from the successor with the FC failing, Active and
an SIA-REPLY with ACTIVE.

## Events

| Event | When |
| --- | --- |
| `Send(opcode, to, routes)` | UPDATE, QUERY, REPLY, SIA-QUERY or SIA-REPLY; `to` is an interface (multicast) or a neighbor (unicast) |
| `Install(prefix, next_hops)` | the next hops to put in the kernel, `[[address, interface], ...]`; none removes the route |
| `Transition(prefix, number, from, to)` | one of the sixteen |
| `Stuck(neighbor, prefix)` | a neighbor that did not answer in the active time |

## Not yet

IPv6 (its own spec), the wide metric, route tags and filters, summaries,
stub routers and the default-route flags. DUAL takes the classic IPv4
TLVs and ignores the others.

## Tests

`test/unit/dual_test.rb` drives `Dual` alone, each transition in its own
test. `test/unit/router_test.rb` runs 3.6's worked example, Figures 2 to
4, on `test/support/wire.rb`, and a neighbor that never replies through
to its reset. `test/unit/docs/dual_doc_test.rb` holds this document's
tables to the code.

`test/functional/property_test.rb` is the property test of routescope
`docs/design/eigrp.md`, "Tests". It builds 300 random topologies of 3 to
8 routers, each with a loopback network, links of random delay between
them, and our `Router` on `test/support/wire.rb` and a manual clock. Once
each has converged, it makes one random change: a link cut silently (the
hold time finds it), a link cut with the carrier lost (both ends reset
the neighbor at once), a link's delay changed, or a router's network
withdrawn. It then holds, at every event until every destination is
Passive again:

- no loop in the next hops installed for any destination;
- no next hop through a failed link once the router has lost the
  neighbor on it.

And once Passive, every router reaches each destination that is still
reachable through shortest paths only, at most four, and has no route to
the others. Not through every equal-cost path: one whose RD is not below
the FD fails the FC, and the FD does not grow while Passive.

Each topology has its own seed, `EIGRP4R_SEED` (1 by default) plus its
number, and a failure names the seed, the links and the change, so it
can be run again. `EIGRP4R_TOPOLOGIES` sets how many run. 300 take about
12 s; seeds 1 to 1000 and 5001 to 6000 passed.

It found the two departures this document's transitions section
describes: the route left Passive on a feasible successor while a
cheaper path failed the FC, and an Active route reported the distance it
went Active with. It catches a FC of `<=` and a FC left out (loops, and
routes that never go Passive) and a Passive state kept on any feasible
successor. Split horizon it does not catch: the FC keeps the routes loop
free without it, and `dual_test.rb` holds it.
