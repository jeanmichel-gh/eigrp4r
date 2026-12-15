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

require 'eigrp/router'
require 'eigrp/runtime/clock'
require 'eigrp/runtime/scheduler'
require 'eigrp/daemon/config'
require 'eigrp/daemon/events'
require 'eigrp/daemon/kernel'
require 'eigrp/daemon/candidate'

module EIGRP
  module Daemon
    # eigrp4rd without sockets or threads: the part a test runs on a
    # manual clock, as ldp4r's and bfd4r's Core. The program wraps it with
    # the loop (Runner), the raw sockets (Io) and the API.
    #
    # Each input goes to the Router; what it says happened goes on the
    # event stream, and what is left for the sockets comes back: the
    # Transport::Send packets, in order.
    #
    # With a netlink (Netlink, or a fake), the kernel follows what DUAL
    # installs after every input (Kernel); without one, nothing is
    # written, as in the unit tests of the protocol.
    #
    #   core = Core.new(config: c, clock: clock, netlink: Netlink.new)
    #   sends = core.start
    #   sends = core.receive('eth1', '10.0.1.2', octets, multicast: true)
    #   sends = core.tick if core.next_due && core.next_due <= clock.now
    class Core
      DUAL_OPCODES = %i[query reply sia_query sia_reply].freeze

      attr_reader :config, :router, :events, :clock, :kernel, :candidate

      def initialize(config:, clock:, events: nil, netlink: nil)
        @config = config
        @kernel = netlink && Kernel.new(netlink: netlink, metric: config.kernel_metric)
        @clock = clock
        @scheduler = Runtime::Scheduler.new(clock)
        @events = events || Events.new(clock: -> { clock.wall })
        @sends = []
        @router = Router.new(scheduler: @scheduler, output: method(:output), **config.router_options)
        @candidate = Candidate.new(self)
      end

      def now = @clock.now

      def next_due = @scheduler.next_due

      # HELLOs on every interface that is not passive, and each
      # interface's subnet as connected.
      def start
        note_all(@kernel.start) if @kernel
        @router.start
        @config.networks.each { |name, prefix| @router.network(prefix, name) }
        take
      end

      def receive(interface, source, octets, multicast: false)
        @router.receive(octets, interface: interface, source: source, multicast: multicast)
        take
      end

      def tick
        @scheduler.run_due
        take
      end

      # A goodbye on every interface (6.7.7), and our routes out of the
      # kernel.
      def stop
        @router.stop
        sends = take
        note_all(@kernel.stop) if @kernel
        sends
      end

      # Resets one neighbor, or all, as the hold time would; each comes
      # back with its next HELLO.
      def clear_neighbors(address = nil)
        nbs = @router.neighbors.select { address.nil? || _1.address == address }
        raise ArgumentError, "no neighbor #{address}" if address && nbs.empty?

        nbs.each { @router.transport.reset(_1, :cleared) }
        [nbs.map(&:address), take]
      end

      # ---- what the API answers ----

      def topology(prefix = nil)
        dual = @router.dual
        list = prefix ? [dual.destination(prefix)].compact : dual.prefixes.map { dual.destination(_1) }
        raise ArgumentError, "no destination #{prefix}" if prefix && list.empty?

        list.map do |d|
          { prefix: d.prefix, state: d.state.to_s, origin: d.oij, fd: d.fd,
            successors: d.successors.map { via(_1) },
            paths: d.paths.values.map do |p|
              { via: via(p.source), interface: p.interface, rd: p.rd, cd: p.cd, external: !p.internal?,
                feasible: p.rd < d.fd || d.successors.include?(p.source),
                reported: p.reported.to_tlv, computed: p.computed.to_tlv }
            end,
            replies_awaited: d.pending.map { via(_1) }.sort }
        end
      end

      def neighbors
        @router.neighbors.map do |nb|
          { address: nb.address, interface: nb.interface, state: nb.up? ? 'up' : 'pending',
            hold_left: nb.expires_at && (nb.expires_at - now).round(3), uptime: (now - nb.since).round(3),
            srtt: nb.srtt && nb.srtt.round(3), rto: nb.rto.round(3), queue: nb.queue.size,
            last_sequence: nb.last_sequence }
        end
      end

      def interfaces
        @config.interfaces.map do |name, i|
          nbs = @router.neighbors.select { _1.interface == name }
          { name: name, address: "#{i[:address]}/#{i[:length]}", bandwidth: i[:bandwidth], delay: i[:delay],
            mtu: i[:mtu], passive: i[:passive], authentication: i[:authentication]&.mode,
            hello_interval: i[:passive] ? nil : @config.hello_interval, hold_time: i[:passive] ? nil : @config.hold_time,
            neighbors: nbs.map(&:address), pending_packets: nbs.sum { _1.queue.size } }
        end
      end

      # What DUAL installs: a connected subnet is the kernel's own, and
      # is not here. A route that is Active has no next hop (eigrp.md,
      # "The kernel while a route is Active"). With a kernel, each says
      # whether it is in, why not, and what the kernel itself holds.
      def routes
        view = @kernel&.view || {}
        @router.kernel.sort.map do |prefix, hops|
          row = { prefix: prefix, next_hops: hops.map { |a, i| { via: a, interface: i } } }
          next row unless @kernel

          row.merge(installed: @kernel.installed[prefix] == hops, error: @kernel.failed[prefix],
                    kernel: (view[prefix] || []).map { |a, i| { via: a, interface: i } })
        end
      end

      # A committed file (Candidate#commit). With +reset+, a new router
      # in place of this one, every neighbor told goodbye; else each
      # change made live. Answers the sends.
      def reconfigure(config, reset:)
        old = @config
        @config = config
        if reset
          @router.neighbors.each do |nb|
            publish(:neighbor, "#{nb.address} on #{nb.interface} down: config", nb, level: :warn, state: 'down',
                                                                                     reason: 'config')
          end
          @router.stop
          @router = Router.new(scheduler: @scheduler, output: method(:output), **config.router_options)
          @router.start
          config.networks.each { |name, prefix| @router.network(prefix, name) }
        else
          live(old, config)
        end
        note_all(@kernel.remetric(config.kernel_metric)) if @kernel
        take
      end

      private

      def live(old, config)
        if [old.hello_interval, old.hold_time] != [config.hello_interval, config.hold_time]
          @router.transport.update(hello_interval: config.hello_interval, hold_time: config.hold_time)
        end
        @router.dual.sia_time = config.sia_time
        config.interfaces.each do |name, i|
          @router.transport.authenticate(name, i[:authentication]) unless i[:passive] || old.interfaces[name][:authentication] == i[:authentication]
          link = i.slice(:bandwidth, :delay, :mtu)
          @router.dual.link(name, Metric.link(**link)) unless old.interfaces[name].slice(:bandwidth, :delay, :mtu) == link
        end
      end

      def via(source) = source == :connected ? 'connected' : source.address

      # The sends so far; first the kernel follows what DUAL installs.
      # Every packet and timer comes here, so a route the kernel refused
      # is tried again at the next one: a learned route has a neighbor,
      # whose HELLO timer fires every hello_interval.
      def take
        note_all(@kernel.sync(@router.kernel)) if @kernel
        out = @sends
        @sends = []
        out
      end

      def note_all(notes)
        notes.each { |level, message, data| @events.publish(:route, "kernel: #{message}", level: level, data: data) }
      end

      def output(e)
        case e
        when Transport::Send then @sends << e
        when Transport::NeighborNew
          publish(:neighbor, "#{e.neighbor.address} on #{e.neighbor.interface} pending", e.neighbor, state: 'pending')
        when Transport::NeighborUp
          publish(:neighbor, "#{e.neighbor.address} on #{e.neighbor.interface} up", e.neighbor, state: 'up')
        when Transport::NeighborDown
          publish(:neighbor, "#{e.neighbor.address} on #{e.neighbor.interface} down: #{e.reason}", e.neighbor,
                  level: :warn, state: 'down', reason: e.reason.to_s)
        when Transport::Discard, Transport::Record
          e.findings.each do |f|
            @events.publish(:finding, f.to_s, level: e.is_a?(Transport::Discard) ? :warn : :info, peer: e.source,
                                              data: { interface: e.interface, dropped: e.is_a?(Transport::Discard) })
          end
        when Transport::Ignore
          @events.publish(:finding, "ignored: #{e.reason}", level: :debug, peer: e.source,
                                                            data: { interface: e.interface, reason: e.reason.to_s })
        when Dual::Transition
          # Passive to Passive (transitions 1 and 2) is every update:
          # debug, so the stream shows the computations.
          quiet = e.from == :passive && e.to == :passive
          @events.publish(:route, "#{e.prefix} #{e.from} to #{e.to} (transition #{e.number})",
                          level: quiet ? :debug : :info,
                          data: { prefix: e.prefix, transition: e.number, from: e.from.to_s, to: e.to.to_s })
        when Dual::Install
          hops = e.next_hops.map { |a, i| "#{a} on #{i}" }
          @events.publish(:route, "#{e.prefix} #{hops.empty? ? 'no next hop' : "via #{hops.join(', ')}"}",
                          data: { prefix: e.prefix, next_hops: e.next_hops.map { |a, i| { via: a, interface: i } } })
        when Dual::Send
          return unless DUAL_OPCODES.include?(e.opcode)

          to = e.to.is_a?(String) ? "all on #{e.to}" : e.to.address
          prefixes = e.routes.map { _1[:prefix] }
          @events.publish(:dual, "#{e.opcode} to #{to}: #{prefixes.join(', ')}",
                          peer: e.to.is_a?(String) ? nil : e.to.address,
                          data: { opcode: e.opcode.to_s, prefixes: prefixes })
        when Dual::Stuck
          @events.publish(:dual, "stuck in active: #{e.neighbor.address} on #{e.prefix}, reset", level: :warn,
                                                                                                peer: e.neighbor.address, data: { prefix: e.prefix })
        end
      end

      def publish(kind, message, nb, level: :info, **data)
        @events.publish(kind, message, level: level, peer: nb.address, data: { interface: nb.interface, **data })
      end
    end
  end
end
