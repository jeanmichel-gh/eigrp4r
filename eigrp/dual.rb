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

require 'set'
require 'eigrp/metric'

module EIGRP
  # DUAL, RFC 7868 section 3, per destination: the topology table, the
  # Feasibility Condition, the finite state machine of 3.5 and the
  # active-time limit of 4.4.1. It holds no socket and no clock: neighbors
  # come from EIGRP::Transport's events, time from the scheduler, and what
  # it does goes to +output+:
  #
  #   Send        a DUAL message: UPDATE, QUERY, REPLY, SIA-QUERY or
  #               SIA-REPLY, to a neighbor (unicast) or an interface
  #               (multicast to its up neighbors)
  #   Install     a destination's next hops in the kernel; none while it is
  #               Active, since 3.2 calls an Active route unusable
  #   Transition  one of 3.5's sixteen transitions, by its number
  #   Stuck       a neighbor that did not answer in the active time
  #               (4.4.1); its adjacency is reset, option (b)
  #
  # A neighbor is a Transport Neighbor. One still pending has its routes
  # kept in the table and left out of DUAL until it is up (5.3.6).
  class Dual
    Send = Struct.new(:opcode, :to, :routes)
    Install = Struct.new(:prefix, :next_hops)
    Transition = Struct.new(:prefix, :number, :from, :to)
    Stuck = Struct.new(:neighbor, :prefix)

    INFINITY = Metric::INFINITY

    # A neighbor's route to a destination, or our own (+source+ :connected).
    # reported: its vector as received, the RD's; computed: one hop
    # further, over our link, the CD's. external: the exterior fields of an
    # external route, else nil. interface: the link it is learned over.
    Path = Struct.new(:source, :reported, :computed, :external, :rd, :cd, :interface) do
      def internal? = external.nil?
      def connected? = source == :connected
    end

    # One entry of the topology table, and its state in the FSM.
    class Destination
      attr_accessor :prefix, :state, :fd, :successors, :paths, :oij, :querier, :pending, :advertised,
                    :sent, :sia, :sia_timer, :installed

      def initialize(prefix)
        @prefix = prefix
        @state = :passive
        @fd = INFINITY
        @successors = []
        @paths = {}
        @oij = nil
        @querier = nil
        @pending = Set.new
        @advertised = Metric.unreachable
        @sent = {}
        @sia = {}
        @installed = []
      end

      def active? = @state == :active
    end

    # k            the six K-values
    # links        { interface => Metric.link(...) }: each link's own vector
    # sia_time     the active time of 4.4.1, 180 s by default; the first
    #              SIA-QUERY goes at half of it
    # max_paths    equal-cost successors installed, at most
    attr_reader :k, :links, :sia_time, :max_paths
    # A new active time takes effect at the next half-interval a
    # destination starts; one running keeps its own.
    attr_writer :sia_time

    def initialize(scheduler:, output:, links:, k: TLV::Parameter::DEFAULT_K, sia_time: 180, max_paths: 4)
      @scheduler = scheduler
      @output = output
      @links = links.dup
      @k = k
      @sia_time = sia_time
      @max_paths = max_paths
      @table = {}
      @origins = {} # prefix => the Metric a connect was given
      @neighbors = {}
      @outbox = []
      @depth = 0
    end

    # The destinations, by prefix.
    def destination(prefix) = @table[prefix]

    def prefixes = @table.keys

    # Cancels every active timer, for a router that stops: none fires
    # into a DUAL no longer listened to.
    def stop
      @table.each_value { |d| d.sia_timer&.cancel }
    end

    # What show.topology will answer: one Hash per destination.
    def table
      @table.values.map do |d|
        { prefix: d.prefix, state: d.state, fd: d.fd, successors: d.successors.map { name(_1) },
          paths: d.paths.values.map { |p| { via: name(p.source), rd: p.rd, cd: p.cd, external: !p.internal? } } }
      end
    end

    # ---- neighbors, from Transport's events ----

    # NeighborNew: pending. Its routes are kept, not used.
    def neighbor_new(nb)
      @neighbors[nb] = :pending
    end

    # NeighborUp: our whole table goes to it by unicast (4.1), and the
    # routes it sent while pending enter DUAL as if just received.
    def neighbor_up(nb)
      batch do
        @neighbors[nb] = :up
        @table.each_value do |d|
          if d.active?
            d.sent.delete(nb.interface) # it hears of d once d is Passive
          elsif !(v = vector_for(d, nb.interface)).unreachable?
            queue(:update, nb, tlv(d, v))
          end
        end
        @table.values.select { _1.paths.key?(nb) }.each { |d| handle(d, :update, nb) }
      end
    end

    # NeighborDown: every route through it is gone, and it answers no
    # QUERY (3.5, 8 to 10).
    def neighbor_down(nb)
      batch do
        @neighbors.delete(nb)
        @table.values.select { |d| d.paths.key?(nb) || d.pending.include?(nb) || d.successors.include?(nb) }
              .each do |d|
          d.paths.delete(nb)
          handle(d, :down, nb)
        end
      end
    end

    # ---- what comes in ----

    # A DUAL packet's routes, from Transport's Deliver: +opcode+ :update,
    # :query, :reply, :sia_query or :sia_reply; +tlvs+ its TLVs. Classic
    # IPv4 routes take part; other TLVs are left to their own steps.
    def receive(opcode, nb, tlvs)
      batch do
        tlvs.each do |t|
          next unless DUAL_OPCODES.include?(opcode) && %i[ipv4_internal ipv4_external].include?(t.to_hash[:type])

          h = t.to_hash
          external = h[:type] == :ipv4_external ? h.slice(*EXTERIOR) : nil
          Array(h[:prefix]).each { |prefix| route_in(opcode, nb, prefix, Metric.of(h), external, Array(h[:flags])) }
        end
      end
    end

    # A directly connected network on +interface+, advertised as an
    # internal route (5.4.1.1); nil takes it away.
    #
    # +metric+, a Metric, is the vector advertised in place of the
    # link's: eigrp4r-sim's routes, each as far away as it is told.
    def connect(prefix, interface, metric: nil)
      batch do
        d = (@table[prefix] ||= Destination.new(prefix))
        if interface
          l = @links.fetch(interface)
          v = metric || Metric.new(l.delay, l.bandwidth, l.mtu, 0, l.reliability, l.load)
          metric ? @origins[prefix] = metric : @origins.delete(prefix)
          d.paths[:connected] = path(:connected, Metric.new(0, 0, l.mtu, 0, 255, 1), v, nil, interface)
        else
          @origins.delete(prefix)
          d.paths.delete(:connected)
        end
        handle(d, :link, :connected)
      end
    end

    # A link's cost changed, or it is set for the first time (3.5, 2 and 4).
    def link(interface, metric)
      batch do
        @links[interface] = metric
        @table.values.each do |d|
          d.paths.values.select { |p| p.interface == interface }.each do |p|
            next connect(d.prefix, interface, metric: @origins[d.prefix]) if p.connected?

            q = d.paths[p.source] = path(p.source, p.reported, p.reported.through(metric), p.external, interface)
            handle(d, q.cd > p.cd ? :worse : :link, p.source)
          end
        end
      end
    end

    private

    DUAL_OPCODES = %i[update query reply sia_query sia_reply].freeze
    EXTERIOR = %i[origin_router external_as admin_tag external_metric external_protocol external_flags].freeze

    def route_in(opcode, nb, prefix, vector, external, flags)
      d = @table[prefix]
      if d.nil?
        # 4.3: a REPLY for a destination not in the table is dropped; an
        # unreachable UPDATE for one adds nothing.
        return if %i[reply sia_reply].include?(opcode)
        return if vector.unreachable? && opcode == :update

        d = @table[prefix] = Destination.new(prefix)
      end
      case opcode
      when :sia_reply then return sia_reply(d, nb, flags)
      when :reply then return unless d.active? # 4.3: dropped unless Active
      end
      record(d, nb, vector, external)
      return unless @neighbors[nb] == :up # 5.3.6: a pending neighbor takes no part

      case opcode
      when :sia_query then sia_query_in(d, nb)
      else handle(d, opcode, nb)
      end
      forget(d)
    end

    # "For all steps, the topology table is updated with the new metric
    # information" (3.5). An unreachable route is no route.
    def record(d, nb, vector, external)
      if vector.unreachable?
        d.paths.delete(nb)
      else
        d.paths[nb] = path(nb, vector, vector.through(@links.fetch(nb.interface)), external, nb.interface)
      end
    end

    def path(source, reported, computed, external, interface)
      Path.new(source, reported, computed, external, reported.composite(@k), computed.composite(@k), interface)
    end

    # ---- the FSM of 3.5 ----
    #
    # +kind+ is what happened to +nb+'s path: :update, :query or :reply
    # received, :link (a link cost that did not grow), :worse (one that
    # grew) or :down (the neighbor gone). Figure 1's oij: 0, a metric
    # increase while Active; 1, we originated the QUERY; 2, a QUERY from,
    # or a link increase to, the successor while Active; 3, the QUERY came
    # from the successor.

    def handle(d, kind, nb)
      d.active? ? active(d, kind, nb) : passive(d, kind, nb)
    end

    def passive(d, kind, nb)
      successor = d.successors.include?(nb)
      # 3.3: the route stays Passive "if, after the topology change, the
      # neighbor providing the least cost path meets the Feasibility
      # Condition" (3.2's successor). A QUERY from another neighbor leaves
      # the successor as it is (1): any feasible successor will do.
      fs = kind == :query && !successor ? feasible(d) : least_cost_feasible(d)
      if !fs.empty?
        kind == :query && !successor ? query_from_other(d, nb, fs) : change_with_feasible_successor(d, kind, nb, fs)
      elsif d.successors.empty?
        reply(d, nb) if kind == :query # 3.3: no route, no computation
      elsif kind == :query && successor
        query_from_successor(d, nb)
      else
        # A QUERY from another neighbor changes no successor's path, so it
        # never ends here: the successors' FC still holds.
        successor_lost(d)
      end
    end

    def active(d, kind, nb)
      successor = d.successors.include?(nb)
      case kind
      when :reply then replied(d, nb)
      when :query then successor ? query_from_successor_while_active(d, nb) : query_from_other_while_active(d, nb)
      when :update then change_while_active(d)
      else # :link, :worse, :down
        if successor && kind != :link
          case d.oij
          when 1 then successor_link_after_our_query(d, nb)
          when 3 then successor_link_after_its_query(d, nb)
          else replied(d, nb)
          end
        elsif kind == :down
          replied(d, nb)
        else
          change_while_active(d)
        end
      end
      all_replied(d) if d.active? && d.pending.empty?
    end

    def all_replied(d)
      case d.oij
      when 0 then feasible(d).empty? ? no_feasible_successor_after_change(d) : feasible_after_change(d)
      when 1 then all_replied_to_our_query(d)
      when 2 then feasible(d).empty? ? no_feasible_successor_after_its_query(d) : feasible_after_its_query(d)
      when 3 then all_replied_to_its_query(d)
      end
    end

    # (1) A QUERY from a neighbor that is not the successor, with a
    # feasible successor: Passive, and a REPLY.
    def query_from_other(d, nb, fs)
      select(d, fs)
      transition(d, 1, :passive)
      reply(d, nb)
      settle(d)
    end

    # (2) A connected interface or a neighbor's metric changed, and a
    # feasible successor remains: Passive, the successors chosen again,
    # an UPDATE if what we advertise changed; a REPLY to a QUERY.
    def change_with_feasible_successor(d, kind, nb, fs)
      select(d, fs)
      transition(d, 2, :passive)
      reply(d, nb) if kind == :query
      settle(d)
    end

    # (3) A QUERY from the successor and no feasible successor: Active,
    # oij 3, a QUERY to every neighbor but the successor (split horizon,
    # 5.4.2.3).
    def query_from_successor(d, nb)
      go_active(d, 3, 3, querier: nb, split: nb)
    end

    # (4) Any other change that leaves no feasible successor: Active,
    # oij 1, a QUERY to every neighbor.
    def successor_lost(d)
      go_active(d, 1, 4)
    end

    # (5) A QUERY from the successor while Active: oij 2, and the REPLY it
    # is owed goes once the route is Passive.
    def query_from_successor_while_active(d, nb)
      d.oij = 2 if [0, 1].include?(d.oij)
      d.querier = nb
      transition(d, 5, :active)
    end

    # (6) A QUERY from another neighbor while Active: recorded, and a REPLY
    # with the distance through the successor as it is now.
    def query_from_other_while_active(d, nb)
      report_current(d)
      reply(d, nb)
      transition(d, 6, :active)
    end

    # (7) A metric change from a neighbor while Active: recorded only;
    # no QUERY or UPDATE goes out while Active.
    def change_while_active(d)
      transition(d, 7, :active)
    end

    # (8) A REPLY, or the neighbor gone: its reply flag cleared.
    def replied(d, nb)
      transition(d, 8, :active) if d.pending.delete?(nb)
    end

    # (9) The successor's link failed or grew after we queried: as its
    # REPLY, and oij 0.
    def successor_link_after_our_query(d, nb)
      d.pending.delete(nb)
      d.oij = 0
      transition(d, 9, :active)
    end

    # (10) The same after the successor queried: as its REPLY, and oij 2.
    def successor_link_after_its_query(d, nb)
      d.pending.delete(nb)
      d.oij = 2
      transition(d, 10, :active)
    end

    # (11) Every REPLY in after a change while Active, and no feasible
    # successor: a new QUERY, oij 1.
    def no_feasible_successor_after_change(d)
      report_current(d)
      query(d, 1, 11)
    end

    # (12) Every REPLY in, the successor having queried, and no feasible
    # successor: a new QUERY, oij 3, the successor left out again.
    def no_feasible_successor_after_its_query(d)
      report_current(d)
      query(d, 3, 12, split: d.querier)
    end

    # (13) Every REPLY in to the QUERY the successor started: Passive, the
    # FD reset, and a REPLY to the old successor.
    def all_replied_to_its_query(d)
      go_passive(d, 13, reset: true)
    end

    # (14) Every REPLY in after a change while Active, and the FC met:
    # Passive.
    def feasible_after_change(d)
      go_passive(d, 14, reset: false)
    end

    # (15) Every REPLY in to our own QUERY: the FD reset to infinity, the
    # least reported distance chosen, Passive.
    def all_replied_to_our_query(d)
      go_passive(d, 15, reset: true)
    end

    # (16) Every REPLY in, the successor having queried, and a feasible
    # successor: Passive, and a REPLY to the successor.
    def feasible_after_its_query(d)
      go_passive(d, 16, reset: false)
    end

    # Paths DUAL may use: ours, and those of up neighbors, reachable.
    # Internal routes are preferred to external ones whatever the metric
    # (5.4.1).
    def usable(d)
      paths = d.paths.values.select { |p| p.cd < INFINITY && (p.connected? || @neighbors[p.source] == :up) }
      internal = paths.select(&:internal?)
      internal.empty? ? paths : internal
    end

    # 3.3: a neighbor whose RD is below our FD.
    def feasible(d)
      usable(d).select { |p| p.rd < d.fd }
    end

    # The feasible paths at the least CD of all usable paths; none when a
    # path that fails the FC is cheaper than every one that meets it.
    def least_cost_feasible(d)
      least = usable(d).map(&:cd).min
      feasible(d).select { |p| p.cd == least }
    end

    def go_active(d, oij, number, querier: nil, split: nil)
      d.state = :active
      d.querier = querier
      d.advertised = through_successors(d)
      install(d)
      transition(d, number, :passive, :active)
      query(d, oij, nil, split: split)
    end

    # A QUERY to every up neighbor but +split+: by multicast on an
    # interface where all its neighbors are asked, else by unicast to each.
    def query(d, oij, number, split: nil)
      d.oij = oij
      transition(d, number, :active) if number
      up = @neighbors.select { |_, s| s == :up }.keys
      targets = up - [split]
      d.pending = Set.new(targets)
      targets.group_by(&:interface).each do |ifname, asked|
        v = d.sent[ifname] = vector_for(d, ifname)
        if asked.size == up.count { _1.interface == ifname }
          queue(:query, ifname, tlv(d, v))
        else
          asked.each { queue(:query, _1, tlv(d, v)) }
        end
      end
      start_sia(d)
      all_replied(d) if d.pending.empty?
    end

    # While Active, what we report is the distance through the successor
    # as it is now: 3.2 keeps the successor and the FD as they were and
    # reflects what is learned "only in CDs", the successor's among them.
    # A REPLY with the distance the route went Active with, sent after the
    # successor has said it lost the route, lets the querier take us as
    # its successor while we take it: a loop, then each Active on the
    # other's QUERY with neither able to reply (test/functional/
    # property_test.rb, seeds 158 and 240 before this).
    def report_current(d)
      d.advertised = through_successors(d)
    end

    # Every QUERY we were sent while Active is answered here, once.
    def go_passive(d, number, reset:)
      querier = d.querier
      d.fd = INFINITY if reset
      select(d, feasible(d))
      d.state = :passive
      d.oij = nil
      d.querier = nil
      d.pending.clear
      stop_sia(d)
      transition(d, number, :active, :passive)
      reply(d, querier) if querier
      settle(d)
    end

    # The successors: the feasible paths at the least CD, up to max_paths;
    # the FD never grows while Passive (3.3).
    def select(d, fs)
      if fs.empty?
        d.successors = []
        d.fd = INFINITY
        d.advertised = Metric.unreachable
        return
      end
      best = fs.map(&:cd).min
      chosen = fs.select { _1.cd == best }.sort_by { |p| key(p.source) }.first(@max_paths)
      d.successors = chosen.map(&:source)
      d.fd = [d.fd, best].min
      d.advertised = chosen.first.computed
    end

    # Passive again, or still: the kernel, and an UPDATE where what we
    # tell an interface changed.
    def settle(d)
      install(d)
      advertise(d)
      @table.delete(d.prefix) if d.paths.empty? && d.successors.empty?
    end

    def through_successors(d)
      d.successors.filter_map { d.paths[_1] }.min_by(&:cd)&.computed || Metric.unreachable
    end

    # ---- what goes out ----

    # 5.4.2: poison reverse. On the interface of a successor the
    # destination is told unreachable.
    def vector_for(d, interface)
      return Metric.unreachable if d.successors.any? { |s| s != :connected && s.interface == interface }

      d.advertised
    end

    def advertise(d)
      @neighbors.select { |_, s| s == :up }.keys.map(&:interface).uniq.each do |ifname|
        v = vector_for(d, ifname)
        next if d.sent[ifname] == v || (d.sent[ifname].nil? && v.unreachable?)

        d.sent[ifname] = v
        queue(:update, ifname, tlv(d, v))
      end
    end

    def reply(d, nb, opcode: :reply, flags: [])
      return unless @neighbors[nb] == :up

      queue(opcode, nb, tlv(d, vector_for(d, nb.interface), flags: flags))
    end

    def install(d)
      hops = d.active? ? [] : d.successors.reject { _1 == :connected }.map { |nb| [nb.address, nb.interface] }
      return if hops == d.installed

      d.installed = hops
      emit(Install.new(d.prefix, hops))
    end

    def tlv(d, vector, flags: [])
      best = d.successors.filter_map { d.paths[_1] }.first
      h = { next_hop: '0.0.0.0', **vector.to_tlv, prefix: d.prefix }
      h[:flags] = flags unless flags.empty?
      if best&.external
        { type: :ipv4_external, **best.external, **h }
      else
        { type: :ipv4_internal, **h }
      end
    end

    def queue(opcode, to, route)
      slot = @outbox.find { |o| o.opcode == opcode && o.to.equal?(to) }
      slot ? slot.routes << route : @outbox << Send.new(opcode, to, [route])
    end

    # Messages go out once a whole packet, or event, is processed (4.2,
    # 4.3): one per opcode and neighbor or interface.
    def batch
      @depth += 1
      yield
    ensure
      @depth -= 1
      flush if @depth.zero?
    end

    def flush
      out = @outbox
      @outbox = []
      out.each { emit(_1) }
    end

    def emit(event)
      @output.call(event)
    end

    def transition(d, number, from, to = from)
      emit(Transition.new(d.prefix, number, from, to))
    end

    def forget(d)
      @table.delete(d.prefix) if !d.active? && d.paths.empty? && d.successors.empty?
    end

    def key(source)
      source == :connected ? ['', ''] : [source.interface, source.address]
    end

    def name(source)
      source == :connected ? 'connected' : source.address
    end

    # ---- 4.4.1: the active time ----

    def start_sia(d)
      stop_sia(d)
      d.sia = d.pending.to_h { [_1, { queries: 0, replied: false }] }
      sia_timer(d)
    end

    def sia_timer(d)
      timer = @scheduler.after(@sia_time / 2.0) { batch { sia_tick(d, timer) } }
      d.sia_timer = timer
    end

    def stop_sia(d)
      d.sia_timer&.cancel
      d.sia_timer = nil
      d.sia = {}
    end

    # Every half of the active time, for each neighbor still owing a
    # REPLY: the first SIA-QUERY; another after an SIA-REPLY that says it
    # is still Active, up to three in all; else it is stuck, and its
    # adjacency is reset. So with no SIA-REPLY a neighbor is stuck at the
    # whole active time, and with three at twice it.
    def sia_tick(d, timer)
      return unless d.active? && d.sia_timer.equal?(timer)

      d.pending.to_a.each do |nb|
        next unless d.pending.include?(nb)

        s = d.sia[nb] ||= { queries: 0, replied: false }
        if s[:queries].zero? || (s[:replied] && s[:queries] < 3)
          reply(d, nb, opcode: :sia_query)
          s[:queries] += 1
          s[:replied] = false
        else
          emit(Stuck.new(nb, d.prefix))
        end
      end
      sia_timer(d) if d.active? && d.sia_timer.equal?(timer)
    end

    # Only an SIA-REPLY with the ACTIVE flag extends the time; it clears no
    # REPLY flag (docs/design/eigrp.md).
    def sia_reply(d, nb, flags)
      return unless d.active? && d.pending.include?(nb) && flags.include?(:active)

      (d.sia[nb] ||= { queries: 0, replied: false })[:replied] = true
    end

    # 4.4.1.1: Active, an SIA-REPLY saying so; else as a QUERY, with an
    # SIA-REPLY for the answer.
    def sia_query_in(d, nb)
      if d.active?
        reply(d, nb, opcode: :sia_reply, flags: [:active])
      else
        from_successor = d.successors.include?(nb)
        handle(d, :query, nb)
        reply(d, nb, opcode: :sia_reply, flags: [:active]) if d.active? && from_successor
      end
    end
  end
end
