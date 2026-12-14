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

require 'ipaddr'
require 'eigrp/version'
require 'eigrp/packet'
require 'eigrp/fault'
require 'eigrp/metric'
require 'eigrp/behaviour'
require 'eigrp/runtime/scheduler'
require 'eigrp/daemon/events'
require 'eigrp/sim/config'

module EIGRP
  module Sim
    # A request the caller can fix: HTTP 400.
    class Refused < ArgumentError; end
    # A state that refuses the request now: HTTP 409.
    class Busy < StandardError; end

    # eigrp4r-sim without sockets or threads, as eigrp4rd's Core: a test
    # runs it on a manual clock. It answers what Daemon::Runner asks of a
    # Core (clock, next_due, tick, receive, stop), so the program runs it
    # on eigrp4rd's Runner and Io, unchanged.
    #
    # On each interface of its file it runs at most one neighbor, an
    # EIGRP::Behaviour: a correct Router until a script is started, from
    # POST /api/neighbor or /api/behave. Beside it, any packet (send) and
    # any entry of EIGRP::Fault (fault) go out on the interface.
    #
    # Each action answers a Hash; what it sends goes to +out+, a block
    # given the Transport::Send packets, at once. What receive and tick
    # send comes back to the Runner, which sends it.
    class Injector
      SEND_FIELDS = %w[version opcode flags sequence ack vrid as checksum tlvs].freeze
      ROUTE_FIELDS = %w[delay bandwidth mtu hop_count reliability load].freeze
      ACTIONS = {
        'send' => %w[interface to octets] + SEND_FIELDS,
        'fault' => %w[case interface to],
        'neighbor' => %w[interface routes behaviour after period hold prefix],
        'behave' => %w[interface name after period prefix],
        'routes' => %w[interface prefix withdraw] + ROUTE_FIELDS,
        'stop' => %w[interface script]
      }.freeze
      EVENT_KINDS = %i[send fault neighbor behave routes stop acted finding dual].freeze
      # A name in a JSON body that the codec takes as a Symbol.
      NAMES = %i[type opcode flags auth_type].freeze
      KEPT = 100
      GROUP = '224.0.0.10'

      # Octets sent as they are: what Daemon::Io sends is #encode's.
      Raw = Struct.new(:octets) do
        def encode = octets
      end

      attr_reader :events, :config, :clock

      def initialize(config:, clock:, out: ->(_sends) {}, events: nil)
        @config = config
        @clock = clock
        @out = out
        @scheduler = Runtime::Scheduler.new(clock)
        @events = events || Daemon::Events.new(clock: -> { clock.wall }, kinds: EVENT_KINDS)
        @started = now
        @routers = {} # interface => Behaviour
        @routes = Hash.new { |h, k| h[k] = {} } # interface => { prefix => vector }
        @sends = []
        @sent = { send: 0, fault: Hash.new(0), protocol: Hash.new(0) }
        @received = { packets: 0, opcodes: Hash.new(0), undecoded: 0, last: [] }
      end

      # ---- what Daemon::Runner asks of a Core ----

      def now = @clock.now

      def next_due = @scheduler.next_due

      # An injector starts with no neighbor, and so sends nothing.
      def start = take

      def tick
        @scheduler.run_due
        take
      end

      def receive(interface, source, octets, multicast: false)
        keep(interface, source, octets, multicast)
        @routers[interface]&.receive(octets, interface: interface, source: source, multicast: multicast)
        take
      end

      # A goodbye from every neighbor.
      def stop
        @routers.each_value(&:stop)
        @routers.clear
        take
      end

      # ---- the API ----

      def act(action, body)
        keys = ACTIONS.fetch(action) { raise Refused, "unknown action #{action}; one of #{ACTIONS.keys.join(', ')}" }
        unknown = body.keys - keys
        raise Refused, "#{action} takes #{keys.join(', ')}; not #{unknown.join(', ')}" unless unknown.empty?

        answer = __send__("do_#{action}", body)
        @out.call(take)
        answer
      end

      def status
        { version: EIGRP::VERSION, as: @config.as, uptime: (now - @started).round(1),
          interfaces: @config.interfaces.map do |name, i|
            { name: name, address: "#{i[:address]}/#{i[:length]}", neighbor: neighbor_row(name) }
          end }
      end

      def sent
        { send: @sent[:send], fault: @sent[:fault].dup, protocol: @sent[:protocol].dup }
      end

      def received
        { packets: @received[:packets], opcodes: @received[:opcodes].dup, undecoded: @received[:undecoded],
          last: @received[:last].dup }
      end

      def catalog
        { actions: ACTIONS,
          faults: Fault.names.map do |n|
            { name: n, description: Fault.description(n), expect: Fault.expect(n), rfc: Fault.rfc(n),
              state: Fault.state(n), multicast: Fault.multicast?(n), sent: !Fault.source(n) }
          end,
          behaviours: Behaviour::SCRIPTS.map do |name, (does, expect, rfc)|
            { name: name, description: does, expect: expect, rfc: "RFC 7868 #{rfc}", switched: name != :skip_init }
          end }
      end

      def events_since(params)
        n = Integer(params.fetch('since', 0))
        { seq: @events.seq, events: @events.since(n).map(&:to_h) }
      rescue ArgumentError
        raise Refused, "since: #{params['since'].inspect} is not a sequence number"
      end

      private

      # One packet, any field, or its octets, to +to+ or to 224.0.0.10.
      def do_send(b)
        ifname = interface!(b)
        to = b.key?('to') ? address!(b['to'], 'to') : :multicast
        packet = if b.key?('octets')
                   raise Refused, 'octets or the fields, not both' unless (b.keys & SEND_FIELDS).empty?

                   Raw.new(hex(b['octets']))
                 else
                   fields = names(b.slice(*SEND_FIELDS))
                   fields[:as] ||= @config.as
                   Packet.new(fields)
                 end
        octets = packet.encode
        @sends << Transport::Send.new(packet, ifname, to)
        @sent[:send] += 1
        shown = to == :multicast ? GROUP : to
        @events.publish(:send, "send #{octets.bytesize} octets on #{ifname} to #{shown}",
                        data: { interface: ifname, to: shown, octets: octets.bytesize })
        { sent: 1, interface: ifname, to: shown, octets: octets.bytesize }
      rescue ArgumentError => e
        raise Refused, e.message
      end

      # One entry of EIGRP::Fault, after the packets it needs first. An
      # entry from an up neighbor needs ours up there, with nothing in
      # flight to it, and goes under sequence numbers taken off its
      # counter; one from a pending neighbor needs no neighbor of ours
      # there, and goes after a HELLO.
      def do_fault(b)
        name = b['case'].to_s.to_sym
        raise Refused, "case #{b['case'].inspect}: one of #{Fault.names.join(', ')}" unless Fault.names.include?(name)
        raise Refused, "#{name} comes from #{Fault.source(name)}: eigrp4r-sim sends IPv4 only" if Fault.source(name)

        ifname = interface!(b)
        as = @config.as
        router = @routers[ifname]
        if Fault.state(name) == :pending
          raise Busy, "#{name} comes from a neighbor still pending: stop ours on #{ifname} first" if router

          to = address!(b['to'], 'to')
          packets = [[Fault.hello(as), :multicast], [Fault.build(name, as: as), to]]
        else
          nb = up_neighbor(router, ifname, b['to'])
          to = Fault.multicast?(name) ? :multicast : nb.address
          packets = renumber(router, Fault.before(name, as: as) + [Fault.build(name, as: as)]).map { [_1, to] }
        end
        packets.each { |pk, dest| @sends << Transport::Send.new(pk.is_a?(Packet) ? pk : Raw.new(pk), ifname, dest) }
        @sent[:fault][name] += 1
        shown = to == :multicast ? GROUP : to
        @events.publish(:fault, "fault #{name} on #{ifname} to #{shown}",
                        data: { interface: ifname, to: shown, case: name, expect: Fault.expect(name) })
        sequences = packets.map(&:first).grep(Packet).map(&:sequence).reject(&:zero?)
        { case: name, sent: packets.size, interface: ifname, to: shown, description: Fault.description(name),
          expect: Fault.expect(name), rfc: Fault.rfc(name), sequences: sequences }
      end

      def do_neighbor(b)
        ifname = interface!(b)
        raise Busy, "a neighbor runs on #{ifname}; stop it first" if @routers[ifname]

        name = b.key?('behaviour') ? script!(b['behaviour']) : nil
        routes = Array(b.fetch('routes', [])).map { route!(_1) }
        timing = { after: seconds!(b, 'after', 1.0), period: seconds!(b, 'period', 3.0),
                   hold: seconds!(b, 'hold', 5.0), prefix: b['prefix'] && prefix!(b['prefix']) }
        # Every script but skip_init starts as /api/behave would, so the
        # file's K-values stay the neighbor's own.
        router = Behaviour.new(name == :skip_init ? name : nil, scheduler: @scheduler,
                                                                output: ->(e) { output(ifname, e) }, **timing,
                                                                **@config.router_options(ifname))
        router.behave(name, **timing.slice(:after, :period, :prefix)) if name && name != :skip_init
        @routers[ifname] = router
        @routes.delete(ifname)
        router.start
        routes.each { |prefix, vector| advertise(ifname, prefix, vector) }
        @events.publish(:neighbor, "neighbor on #{ifname}#{" as #{name}" if name}",
                        data: { interface: ifname, behaviour: name, routes: routes.map(&:first) }.compact)
        neighbor_row(ifname)
      end

      def do_behave(b)
        ifname = interface!(b)
        router = @routers[ifname] or raise Busy, "no neighbor on #{ifname}: POST /api/neighbor first"
        raise Busy, "#{router.name} is running on #{ifname}; stop it first (script: true)" if router.name

        name = script!(b['name'])
        raise Refused, 'skip_init acts only from the start: POST /api/neighbor with it' if name == :skip_init

        prefix = b['prefix'] && prefix!(b['prefix'])
        router.behave(name, after: seconds!(b, 'after', 1.0), period: seconds!(b, 'period', 3.0), prefix: prefix)
        @events.publish(:behave, "behave #{name} on #{ifname}: #{router.description}",
                        data: { interface: ifname, name: name })
        { interface: ifname, behaviour: name, description: router.description, expect: router.expect,
          rfc: router.rfc }
      end

      def do_routes(b)
        ifname = interface!(b)
        raise Busy, "no neighbor on #{ifname}: POST /api/neighbor first" unless @routers[ifname]

        if b['withdraw']
          raise Refused, 'withdraw takes no metric' unless (b.keys & ROUTE_FIELDS).empty?

          prefix = prefix!(b['prefix'])
          raise Refused, "#{prefix} is not advertised on #{ifname}" unless @routes[ifname].key?(prefix)

          @routes[ifname].delete(prefix)
          @routers[ifname].network(prefix, nil)
          @events.publish(:routes, "withdraw #{prefix} on #{ifname}", data: { interface: ifname, prefix: prefix })
          return { interface: ifname, withdrawn: prefix }
        end
        prefix, vector = route!(b.except('interface', 'withdraw'))
        advertise(ifname, prefix, vector)
        @events.publish(:routes, "advertise #{prefix} on #{ifname}",
                        data: { interface: ifname, prefix: prefix, vector: vector.to_tlv })
        { interface: ifname, prefix: prefix, vector: vector.to_tlv }
      end

      # The neighbor's script alone, or the neighbor, with a goodbye.
      def do_stop(b)
        ifname = interface!(b)
        router = @routers[ifname]
        return { stopped: nil } unless router

        if b['script']
          name = router.unscript
          @events.publish(:stop, "#{name} stopped on #{ifname}", data: { interface: ifname, behaviour: name }) if name
          return { stopped: name && 'script', behaviour: name }.compact
        end
        router.stop
        @routers.delete(ifname)
        @routes.delete(ifname)
        @events.publish(:stop, "neighbor on #{ifname} stopped", data: { interface: ifname })
        { stopped: 'neighbor', interface: ifname }
      end

      # ---- helpers ----

      def take
        out = @sends
        @sends = []
        out
      end

      def output(ifname, e)
        case e
        when Transport::Send
          @sends << e
          @sent[:protocol][e.packet.opcode] += 1
        when Transport::NeighborNew, Transport::NeighborUp
          state = e.is_a?(Transport::NeighborUp) ? 'up' : 'pending'
          @events.publish(:neighbor, "#{e.neighbor.address} on #{ifname} #{state}", peer: e.neighbor.address,
                                                                                    data: { interface: ifname, state: state })
        when Transport::NeighborDown
          @events.publish(:neighbor, "#{e.neighbor.address} on #{ifname} down: #{e.reason}", level: :warn,
                                                                                            peer: e.neighbor.address,
                                                                                            data: { interface: ifname, state: 'down', reason: e.reason.to_s })
        when Transport::Discard, Transport::Record
          e.findings.each do |f|
            @events.publish(:finding, f.to_s, level: :info, peer: e.source,
                                              data: { interface: ifname, dropped: e.is_a?(Transport::Discard) })
          end
        when Behaviour::Acted
          @events.publish(:acted, "#{e.script}: #{e.what}", data: { interface: ifname, behaviour: e.script })
        when Dual::Transition
          return if e.from == :passive && e.to == :passive

          @events.publish(:dual, "#{e.prefix} #{e.from} to #{e.to} (transition #{e.number})",
                          data: { interface: ifname, prefix: e.prefix, transition: e.number })
        when Dual::Stuck
          @events.publish(:dual, "stuck in active: #{e.neighbor.address} on #{e.prefix}", level: :warn,
                                                                                          peer: e.neighbor.address, data: { interface: ifname, prefix: e.prefix })
        end
      end

      def advertise(ifname, prefix, vector)
        @routes[ifname][prefix] = vector
        @routers[ifname].network(prefix, ifname, metric: vector)
      end

      # The packets of an entry, each sequenced one under a number of our
      # own counter, in the entry's order: its 2 is the next number, its
      # 3 the one after.
      def renumber(router, packets)
        numbers = packets.grep(Packet).map(&:sequence).reject(&:zero?)
        return packets if numbers.empty?

        first = router.transport.reserve(numbers.max - 1)
        packets.map do |pk|
          next pk unless pk.is_a?(Packet) && !pk.sequence.zero?

          Packet.new(pk.to_hash.merge(sequence: first + pk.sequence - 2))
        end
      end

      def up_neighbor(router, ifname, to)
        raise Busy, "no neighbor of ours on #{ifname}: POST /api/neighbor first" unless router

        nbs = router.neighbors.select { _1.interface == ifname }
        nb = if to
               nbs.find { _1.address == address!(to, 'to') } or raise Busy, "#{to} is not a neighbor on #{ifname}"
             else
               raise Refused, "#{ifname} has #{nbs.size} neighbors: give to" if nbs.size > 1

               nbs.first or raise Busy, "no neighbor on #{ifname} yet"
             end
        raise Busy, "#{nb.address} is not up yet" unless nb.up?
        raise Busy, "#{nb.queue.size} packet(s) to #{nb.address} wait for acknowledgment; try again" unless nb.queue.empty?

        nb
      end

      def neighbor_row(ifname)
        router = @routers[ifname] or return nil
        { behaviour: router.name, description: router.description,
          neighbors: router.neighbors.map do |nb|
            { address: nb.address, state: nb.up? ? 'up' : 'pending', queue: nb.queue.size }
          end,
          routes: @routes[ifname].map { |prefix, v| { prefix: prefix, vector: v.to_tlv } } }
      end

      def keep(interface, source, octets, multicast)
        @received[:packets] += 1
        row = { interface: interface, from: source, multicast: multicast, octets: octets.bytesize }
        begin
          pk = Packet.new(octets)
          @received[:opcodes][pk.opcode] += 1
          row.merge!(opcode: pk.opcode, flags: pk.flags, sequence: pk.sequence, ack: pk.ack, tlvs: pk.tlvs.size)
        rescue StandardError
          @received[:undecoded] += 1
          row[:undecoded] = true
        end
        @received[:last] << row
        @received[:last].shift if @received[:last].size > KEPT
      end

      def interface!(b)
        name = b['interface']
        return name.to_s if name && @config.interfaces.key?(name.to_s)
        return @config.interfaces.keys.first if name.nil? && @config.interfaces.size == 1

        raise Refused, "interface: one of #{@config.interfaces.keys.join(', ')}#{' is needed' if name.nil?}"
      end

      def address!(text, key)
        a = IPAddr.new(text.to_s)
        raise Refused, "#{key}: #{text.inspect} is not IPv4" unless a.ipv4?

        a.to_s
      rescue IPAddr::Error
        raise Refused, "#{key}: #{text.inspect} is not an address"
      end

      def prefix!(text)
        raise Refused, "prefix: #{text.inspect} needs its length, as 192.0.2.0/24" unless text.to_s.include?('/')

        a = IPAddr.new(text.to_s)
        raise Refused, "prefix: #{text.inspect} is not IPv4" unless a.ipv4?

        "#{a}/#{a.prefix}"
      rescue IPAddr::Error
        raise Refused, "prefix: #{text.inspect} is not a prefix"
      end

      # [prefix, the vector advertised]: delay in tens of microseconds and
      # bandwidth in kb/s, as an interface's in the file.
      def route!(r)
        raise Refused, "a route is an object with a prefix, not #{r.inspect}" unless r.is_a?(Hash)

        unknown = r.keys - (%w[prefix] + ROUTE_FIELDS)
        raise Refused, "a route takes prefix, #{ROUTE_FIELDS.join(', ')}; not #{unknown.join(', ')}" unless unknown.empty?

        n = ->(key, default, range) { whole!(r, key, default, range) }
        v = Metric.link(delay: n.('delay', 10, 1..(0xffff_ffff / 256)), bandwidth: n.('bandwidth', 100_000, 1..10**7),
                        mtu: n.('mtu', 1500, 68..0xff_ffff), reliability: n.('reliability', 255, 0..255),
                        load: n.('load', 1, 1..255))
        v.hop_count = n.('hop_count', 0, 0..255)
        [prefix!(r['prefix']), v]
      end

      def whole!(b, key, default, range)
        return default unless b.key?(key)

        v = b[key]
        raise Refused, "#{key}: #{v.inspect} is not a whole number in #{range}" unless v.is_a?(Integer) && range.cover?(v)

        v
      end

      def seconds!(b, key, default)
        v = b.fetch(key, default)
        raise Refused, "#{key}: #{v.inspect} is not a number of seconds" unless v.is_a?(Numeric) && v >= 0

        v.to_f
      end

      def script!(text)
        name = text.to_s.to_sym
        return name if Behaviour::SCRIPTS.key?(name)

        raise Refused, "behaviour #{text.inspect}: one of #{Behaviour::SCRIPTS.keys.join(', ')}"
      end

      def hex(text)
        raise Refused, "octets: #{text.inspect} is not an even number of hex digits" unless text.is_a?(String) && text.match?(/\A(\h\h)*\z/)

        [text].pack('H*')
      end

      # A JSON body's fields as the codec takes them: Symbol keys, and
      # names (a TLV's type, an opcode, flags) as Symbols.
      def names(value, key = nil)
        case value
        when Hash then value.to_h { |k, v| [k.to_sym, names(v, k.to_sym)] }
        when Array then value.map { names(_1, key) }
        when String then NAMES.include?(key) ? value.to_sym : value
        else value
        end
      end
    end
  end
end
