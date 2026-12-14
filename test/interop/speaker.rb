#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
#
# This file is part of EIGRP4R.
#
# EIGRP4R is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# EIGRP4R is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with EIGRP4R.  If not, see <http://www.gnu.org/licenses/>.
#++

# Our side of the wire check, run by test/interop/lab.rb inside our
# network namespace: EIGRP::Transport on a raw IP socket (protocol 88)
# on one interface, with the system's clock. This is a test harness, not
# the daemon of step 4; it does what that daemon's socket layer will do,
# no more.
#
#   ruby test/interop/speaker.rb IFNAME ADDRESS AS PREFIX EVENTS
#
# It starts its HELLOs, and when a neighbor comes up sends it one UPDATE
# with an internal route to PREFIX. Each event goes to EVENTS as a JSON
# line. USR1 withdraws the route, an UPDATE with it unreachable to every
# neighbor up. It never answers a QUERY or an SIA-QUERY, though its
# transport acknowledges each. TERM says goodbye and exits. With
# EIGRP4R_SPEAKER_WIDE set, the route goes in a Multiprotocol Internal
# Route TLV, with wide metrics (6.9.3), in place of the classic one.

$LOAD_PATH.unshift(File.expand_path('../..', __dir__))
require 'eigrp4r'
require 'socket'
require 'ipaddr'
require 'json'

ifname, address, as, prefix, events = ARGV
abort 'usage: speaker.rb IFNAME ADDRESS AS PREFIX EVENTS' unless events

GROUP = '224.0.0.10'

sock = Socket.new(Socket::AF_INET, Socket::SOCK_RAW, 88)
sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_BINDTODEVICE, ifname)
sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_ADD_MEMBERSHIP, IPAddr.new(GROUP).hton + IPAddr.new(address).hton)
sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_MULTICAST_IF, IPAddr.new(address).hton)
sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_MULTICAST_LOOP, [0].pack('C'))
# What FRR's eigrpd sends with (test/fixtures/frr-plain.pcap): TTL 1,
# TOS 0xc0.
sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_MULTICAST_TTL, [1].pack('C'))
sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_TTL, 1)
sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_TOS, 0xc0)

log = File.open(events, 'a')
log.sync = true
note = ->(h) { log.puts(JSON.generate(h)) }

route = { type: :ipv4_internal, next_hop: '0.0.0.0', delay: 2560, bandwidth: 2560, mtu: 1500, prefix: prefix }
if ENV['EIGRP4R_SPEAKER_WIDE']
  route = { type: :mp_internal, afi: :ipv4, router_id: address, mtu: 1500, delay: 10_000_000, bandwidth: 100_000,
            next_hop: '0.0.0.0', prefix: prefix }
end
transport = nil
output = lambda do |e|
  case e
  when EIGRP::Transport::Send
    dest = e.multicast? ? GROUP : e.to
    octets = e.packet.encode
    sock.send(octets, 0, Socket.sockaddr_in(0, dest))
    note.(event: 'send', to: dest, hex: octets.unpack1('H*'))
  when EIGRP::Transport::NeighborNew then note.(event: 'new', neighbor: e.neighbor.address)
  when EIGRP::Transport::NeighborUp
    note.(event: 'up', neighbor: e.neighbor.address)
    transport.send_to(e.neighbor, { opcode: :update, tlvs: [route] })
  when EIGRP::Transport::NeighborDown then note.(event: 'down', neighbor: e.neighbor.address, reason: e.reason)
  when EIGRP::Transport::Deliver
    note.(event: 'deliver', neighbor: e.neighbor.address, state: e.neighbor.state, opcode: e.packet.opcode,
          tlvs: e.packet.tlvs.map(&:to_hash).map { |h| h.transform_values { |v| v.is_a?(String) && v.encoding == Encoding::BINARY ? v.unpack1('H*') : v } })
  when EIGRP::Transport::Discard, EIGRP::Transport::Record
    note.(event: e.class.name.split('::').last.downcase, findings: e.findings.map(&:to_s))
  when EIGRP::Transport::Ignore then note.(event: 'ignore', reason: e.reason)
  end
end

clock = EIGRP::Runtime::MonotonicClock.new
scheduler = EIGRP::Runtime::Scheduler.new(clock)
transport = EIGRP::Transport.new(scheduler: scheduler, as: Integer(as), interfaces: { ifname => address }, output: output)

stop = false
withdraw = false
Signal.trap('TERM') { stop = true }
Signal.trap('USR1') { withdraw = true }
transport.start
until stop
  due = scheduler.next_due
  ready = IO.select([sock], nil, nil, due ? [due - clock.now, 0].max : 1.0)
  if ready
    data, from = sock.recvfrom(65_535)
    ihl = (data.getbyte(0) & 0x0f) * 4
    source = from.ip_address
    dest = data.byteslice(16, 4).unpack('C4').join('.')
    payload = data.byteslice(ihl..)
    note.(event: 'receive', from: source, to: dest, hex: payload.unpack1('H*'))
    transport.receive(payload, interface: ifname, source: source, multicast: dest == GROUP)
  end
  scheduler.run_due
  next unless withdraw

  withdraw = false
  gone = route.merge(EIGRP::Metric.unreachable.to_tlv)
  transport.neighbors.select { _1.state == :up }.each { transport.send_to(_1, { opcode: :update, tlvs: [gone] }) }
  note.(event: 'withdrawn', prefix: prefix)
end
transport.stop
note.(event: 'stopped')
