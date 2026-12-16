# eigrp4r-sim, the injector

`eigrp4r-sim` is the injector of routescope `docs/design/eigrp.md`,
"The injector": an EIGRP neighbor driven over HTTP, for labs, scenarios
and the fault matrix. It works as `bfd4r-sim` does, so routescope's
driver can copy its `Bfd4rSim`.

On each interface of its file it runs at most one neighbor. That
neighbor is an `EIGRP::Behaviour`: a correct `EIGRP::Router` until a
script is started. Beside the neighbor, any packet, and any entry of
`EIGRP::Fault`, can be sent on the interface. It installs nothing in
the kernel.

```sh
sudo eigrp4r-sim -f sim.yml
```

## Its file

eigrp4rd's file (`docs/eigrp4rd.md`), less what an injector has no use
for, and the address of its API:

```yaml
as: 100
interfaces:
  eth1: { address: 10.0.1.2/24 }    # bandwidth, delay, mtu: as eigrp4rd's
api: 127.0.0.1:8080                 # the loopback by default
```

`k`, `hello_interval`, `hold_time` and `sia_time` are eigrp4rd's. Each
interface gets a raw socket, as eigrp4rd's do, but no neighbor runs
there until `POST /api/neighbor` starts one. So no interface is
`passive`. eigrp4rd's `socket`, `max_paths` and `kernel_metric` are
refused by name.

## The API

- **The address.** HTTP on `127.0.0.1:8080` by default. A lab reaches
  it with `docker exec`.
- **Reads and actions.** GET reads and POST acts. Each body is a JSON
  object.
- **The header.** A POST needs the header `X-EIGRP4R: routescope`;
  without it, 403.
- **Refusals.** A request the caller can fix answers 400. A state that
  refuses it now, such as a neighbor already running, answers 409. Both
  carry `{"error": "..."}`.
- **The index.** `GET /api` lists the paths.
- **`interface`.** Every action takes it. It may be left out when the
  file has one interface.

| Path | Takes | Does |
| --- | --- | --- |
| `POST /api/send` | `interface`, `to`, `octets`, or the fields `version`, `opcode`, `flags`, `sequence`, `ack`, `vrid`, `as`, `checksum`, `tlvs` | one packet, any field, or its octets as hex; to `to`, or to 224.0.0.10 |
| `POST /api/fault` | `case`, `interface`, `to` | one entry of `EIGRP::Fault`, with the packets it needs first; answers what RFC 7868 expects |
| `POST /api/neighbor` | `interface`, `routes`, `behaviour`, `after`, `period`, `hold`, `prefix` | a neighbor on the interface, advertising `routes`; with `behaviour`, a script from the start |
| `POST /api/behave` | `interface`, `name`, `after`, `period`, `prefix` | a script started on the running neighbor |
| `POST /api/routes` | `interface`, `prefix`, `withdraw`, `delay`, `bandwidth`, `mtu`, `hop_count`, `reliability`, `load` | a route advertised, changed or withdrawn |
| `POST /api/stop` | `interface`, `script` | the neighbor ends, with a goodbye; with `script`, only its script |
| `GET /api/info` | | the version, the API number, every path as `GET /api/status` or `POST /api/fault`, the event kinds and the last event's number: eigrp4rd's `api.info`, in its shape |
| `GET /api/status` | | the interfaces, each neighbor and its routes |
| `GET /api/sent` | | counts: packets sent, faults by name, the neighbors' packets by opcode |
| `GET /api/received` | | counts by opcode, and the last 100 packets received |
| `GET /api/events?since=N` | | the events after sequence number N |
| `GET /api/catalog` | | the actions, the faults and the behaviours |

### Fields as the codec takes them

A packet's fields are the codec's (`docs/building-objects.md`). In a
JSON body, a name is a string. This covers an opcode, a flag, and a
TLV's `type` and `auth_type`.

```json
{ "to": "10.0.1.1", "opcode": "update", "flags": ["cr"], "sequence": 9,
  "tlvs": [{ "type": "ipv4_internal", "next_hop": "0.0.0.0", "prefix": "198.18.0.0/24" }] }
```

### Routes

A route's vector is given in the units of an interface in the file:

- `delay` in tens of microseconds (10 by default);
- `bandwidth` in kb/s (100,000 by default);
- `mtu` (1500 by default);
- `hop_count` (0 by default);
- `reliability` (255 by default);
- `load` (1 by default).

The neighbor advertises the route as an internal route with that vector,
as if the route were that far away. eigrp4rd adds its own link to it.

```json
{ "routes": [{ "prefix": "198.18.0.0/24", "delay": 100 }] }
```

With eigrp4rd's link at 100 Mb/s and a delay of 10, that route's FD at
eigrp4rd is 25,600 + 256 × (100 + 10) = 53,760. `test/interop/sim_test.rb`
reads it from eigrp4rd.

### Faults

Each entry of `docs/faults.md` is one packet from a neighbor in the
state the entry names.

**From an up neighbor** (every entry but one):
- the injector's neighbor must be up on the interface, with nothing of
  its own in flight there; else 409, and the caller tries again;
- the entry's packets go under sequence numbers taken off the
  neighbor's own counter: the entry's 2 is the counter's next number,
  its 3 the one after;
- nothing the neighbor sends afterwards reuses those numbers, so the
  adjacency goes on;
- the answer lists the numbers used.

**From a pending neighbor** (`update_from_pending`):
- no neighbor of ours may run on the interface;
- the entry goes to `to` after one HELLO.

Some entries cannot be sent, or leave something behind:
- **`source_not_link_local`** comes from an IPv6 address. It is
  refused: the injector sends IPv4 only.
- **The route in an entry's UPDATE**, 198.51.100.0/24 or 203.0.113.0/24,
  stays at the receiver until the neighbor goes, since the neighbor
  itself does not know of it.
- **Authentication.** An interface's `authentication`, as eigrp4rd's,
  signs and checks the neighbor's packets (`docs/authentication.md`). A
  fault's octets go as the catalog builds them, unsigned.

### Behaviours

`behaviour` and `name` are the scripts of `docs/faults.md`, "Behaviours".
Their options:
- `after`: seconds from the neighbor's first up, or from the switch on
  an up neighbor, to the script's first act; 1 by default;
- `period`: seconds between flap's turns; 3 by default;
- `hold`: seconds skip_init withholds acknowledgments for; 5 by default;
- `prefix`: the route flap takes away; the neighbor's first by default.

`skip_init` acts only from the start, so `POST /api/behave` refuses it.
`POST /api/stop` with `script` ends a script: the neighbor runs as a
correct router again, with its own K-values and any route flap had taken
away. While a script runs, `POST /api/behave` refuses another.

## How it is built

The injector's work is in `EIGRP::Sim::Injector` (`eigrp/sim/injector.rb`).
It has no socket and no thread, like eigrp4rd's Core, so a test runs it on
a manual clock.
- **Core's interface.** It answers what eigrp4rd's `Daemon::Runner`
  asks of a Core.
- **The program.** `eigrp/sim/server.rb` runs it on eigrp4rd's own
  Runner and raw sockets (`Daemon::Io`), unchanged.
- **The HTTP layer.** `eigrp/sim/http.rb` is bfd4r-sim's, with the
  paths and header changed. It uses the standard library only.

## Tests

- **`test/unit/sim/`**: the file, the HTTP layer (each refusal, and one
  exchange over TCP), and the program on fake sockets, with its goodbye
  at the stop.
- **`test/functional/sim_test.rb`**: the injector against eigrp4rd's
  Core on `test/support/sim_bench.rb`, a manual clock and an in-memory
  link. It covers:
  - a neighbor and its routes, changed and withdrawn, with eigrp4rd's
    FD for each;
  - a packet sent by fields and by octets;
  - every fault entry, each making its finding at eigrp4rd, dropped or
    taken as RFC 7868 expects;
  - a fault's sequence numbers;
  - behaviours started, switched on and off;
  - the goodbye;
  - every refusal.
- **`test/interop/sim_test.rb`**, root: eigrp4r-sim on raw sockets
  against eigrp4rd, each in a network namespace. It covers the neighbor
  and its route in the kernel, a fault, `silent`, and the goodbye at
  TERM.
- **`test/unit/docs/sim_doc_test.rb`** holds this document's table to
  the code.
- **`test/interop/fault_matrix_test.rb`**, root, sends every fault and
  behaviour through eigrp4r-sim to eigrp4rd, and
  **`test/interop/fault_matrix_frr_test.rb`** to FRR's eigrpd; each saves
  its column in `docs/fault-matrix.json` and renders
  `docs/fault-matrix.md`.
