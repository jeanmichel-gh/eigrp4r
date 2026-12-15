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

require 'eigrp/transport'
require 'eigrp/dual'

module EIGRP
  # One router's protocol: EIGRP::Transport and EIGRP::Dual, wired
  # together, with no socket. Transport's neighbors and packets go to
  # Dual; Dual's messages go out through Transport; a neighbor stuck in
  # Active is reset (4.4.1, option (b)). #kernel is what would be
  # installed: { prefix => [[next hop, interface], ...] }. Step 4's
  # eigrp4rd puts sockets and netlink around it; tests put
  # test/support/wire.rb.
  #
  # interfaces  { name => { address:, bandwidth: kbps, delay: tens of us } };
  #             100 Mbps and 10 by default, as FRR and 5.6.1.2's FastEthernet
  # passive     names of interfaces that form no neighbors: Transport sends
  #             and hears nothing there, and Dual still has their link
  # output      called with every event of both, Send included
  class Router
    attr_reader :transport, :dual, :kernel

    def initialize(scheduler:, as:, interfaces:, output:, k: TLV::Parameter::DEFAULT_K, sia_time: 180,
                   max_paths: 4, passive: [], **transport_settings)
      @output = output
      @kernel = {}
      links = interfaces.transform_values do |i|
        Metric.link(**i.slice(:bandwidth, :delay, :mtu))
      end
      @transport = Transport.new(scheduler: scheduler, as: as, k: k, output: method(:from_transport),
                                 interfaces: interfaces.except(*passive).transform_values { _1.fetch(:address) },
                                 **transport_settings)
      @dual = Dual.new(scheduler: scheduler, k: k, links: links, sia_time: sia_time, max_paths: max_paths,
                       output: method(:from_dual))
    end

    def start = @transport.start.then { self }
    # A goodbye on every interface, and DUAL's timers cancelled.
    def stop
      @dual.stop
      @transport.stop
    end
    def neighbors = @transport.neighbors

    def receive(octets, **meta)
      @transport.receive(octets, **meta)
    end

    # A connected network to advertise, on +interface+; nil takes it
    # away. +metric+, a Metric, is advertised in place of the link's.
    def network(prefix, interface, metric: nil)
      @dual.connect(prefix, interface, metric: metric)
    end

    private

    # The event goes out before what DUAL makes of it, so a reader sees
    # the neighbor go down, then its routes move.
    def from_transport(event)
      @output.call(event)
      case event
      when Transport::NeighborNew then @dual.neighbor_new(event.neighbor)
      when Transport::NeighborUp then @dual.neighbor_up(event.neighbor)
      when Transport::NeighborDown then @dual.neighbor_down(event.neighbor)
      when Transport::Deliver then @dual.receive(event.packet.opcode, event.neighbor, event.packet.tlvs)
      end
    end

    def from_dual(event)
      case event
      when Dual::Send
        packet = { opcode: event.opcode, tlvs: event.routes }
        event.to.is_a?(String) ? @transport.multicast(event.to, packet) : @transport.send_to(event.to, packet)
      when Dual::Install
        event.next_hops.empty? ? @kernel.delete(event.prefix) : @kernel[event.prefix] = event.next_hops
      when Dual::Stuck
        @transport.reset(event.neighbor, :stuck_in_active)
      end
      @output.call(event)
    end
  end
end
