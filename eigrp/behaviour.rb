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

module EIGRP
  # The faults a single packet cannot show: a neighbor that misbehaves
  # over time (routescope docs/design/eigrp.md, "EIGRP::Fault and
  # EIGRP::Behaviour"). A Behaviour is that neighbor. It is a correct
  # Router, and its script changes what it sends: the packets its
  # Transport puts on the wire, or the replies its DUAL makes. It answers
  # the calls a Router does, so whatever runs Routers (the tests' Wire,
  # later eigrp4r-sim) runs it the same.
  #
  #   b = Behaviour.new(:no_reply, scheduler:, as: 100, interfaces: { 'e0' => { address: '10.0.1.2' } },
  #                     output: ->(event) { ... })
  #   b.start
  #
  # Scripts that act once the neighbor is up (silent, no_ack, flap,
  # reorder) count +after+ seconds from its first neighbor up. Each act
  # is an Acted event, beside the Router's own.
  class Behaviour < Router
    # name: [what the neighbor does, what RFC 7868 expects of us, the
    # section]
    SCRIPTS = {
      silent: ['stops sending', 'the neighbor goes at hold time, DUAL is told', '5.3.1'],
      no_ack: ['never acknowledges',
               '16 transmissions in all, the first send included (one send and 15 retransmissions), ' \
               'each RTO at most 5 s: the last at 75 s, the reset at 80 s', '5.2'],
      no_reply: ['acknowledges a QUERY and never replies',
                 'the acknowledgment clears nothing; SIA-QUERY at half the SIA time, then stuck in active', '4.4.1'],
      sia_reply: ['answers every SIA-QUERY with SIA-REPLY and never with REPLY',
                  'each SIA-REPLY extends the ACTIVE timer by a half-interval; after the third, stuck in active',
                  '4.4.1.1'],
      k_mismatch: ['sends other K-values', 'no adjacency', '5.3.2'],
      skip_init: ['sends routes before the INIT exchange ends', 'nothing sent to it until it acknowledges',
                  '5.3.5'],
      flap: ['withdraws and gives back a route',
             'the route goes Active only when no feasible successor remains', '3.2'],
      reorder: ['sends sequenced packets out of order', 'out-of-order ones dropped and sent again by it', '5.2']
    }.freeze

    # k_mismatch's K-values: K2 set, where the default has it 0.
    OTHER_K = [1, 1, 1, 0, 0, 0].freeze

    # One act of the script: +what+ in plain words.
    Acted = Struct.new(:script, :what)

    attr_reader :name

    # name      one of SCRIPTS
    # after     seconds from the first neighbor up to the script's first
    #           act: silent, no_ack, flap, reorder
    # period    flap: seconds between taking the route away and giving
    #           it back
    # hold      skip_init: seconds from the start during which it
    #           acknowledges nothing, so our INIT waits
    # prefix    flap: the connected network it flaps; its first when not
    #           given
    # Everything else is the Router's; k_mismatch takes OTHER_K unless
    # k is given.
    def initialize(name, scheduler:, after: 1.0, period: 3.0, hold: 5.0, prefix: nil, **router_options)
      raise ArgumentError, "unknown behaviour #{name.inspect}, one of #{SCRIPTS.keys.join(', ')}" unless SCRIPTS.key?(name)

      @name = name
      @scheduler = scheduler
      @after = after
      @period = period
      @hold = hold
      @prefix = prefix
      @networks = {}
      @up_at = nil
      @acting = false
      @late = {} # reorder: the last sequenced packet sent to each neighbor
      router_options[:k] ||= OTHER_K if name == :k_mismatch
      super(scheduler: scheduler, **router_options)
    end

    def description = SCRIPTS[@name][0]
    def expect = SCRIPTS[@name][1]
    def rfc = "RFC 7868 #{SCRIPTS[@name][2]}"

    def start
      @started_at = @scheduler.now
      super
    end

    def network(prefix, interface)
      @networks[prefix] = interface
      super
    end

    # sia_reply: the SIA-QUERY is acknowledged as any packet; DUAL's own
    # answer is dropped, and an SIA-REPLY with the ACTIVE flag goes
    # instead, for the same routes (4.4.1.1).
    def receive(octets, **meta)
      super
      return unless @name == :sia_reply

      pk = Packet.new(octets.is_a?(Packet) ? octets.encode : octets)
      return unless pk.opcode == :sia_query

      nb = @transport.neighbor(meta[:interface], meta[:source])
      return unless nb

      routes = pk.tlvs.map { _1.to_hash.merge(flags: [:active]) }
      @transport.send_to(nb, { opcode: :sia_reply, tlvs: routes })
      act("an SIA-REPLY with ACTIVE to #{nb.address}")
    end

    private

    def act(what)
      @output.call(Acted.new(@name, what))
    end

    def acting? = @acting

    def from_transport(event)
      first_up if event.is_a?(Transport::NeighborUp) && @up_at.nil?
      return super unless event.is_a?(Transport::Send)

      out = outgoing(event)
      return unless out

      super(out)
      late_copy(out) if @name == :reorder && acting?
    end

    def from_dual(event)
      if %i[no_reply sia_reply].include?(@name) && event.is_a?(Dual::Send) && %i[reply sia_reply].include?(event.opcode)
        return act("no #{event.opcode} to #{event.to.respond_to?(:address) ? event.to.address : event.to}")
      end

      super
    end

    def first_up
      @up_at = @scheduler.now
      return unless %i[silent no_ack flap reorder].include?(@name)

      @scheduler.after(@after) do
        @acting = true
        act(description)
        flap(false) if @name == :flap
      end
    end

    # What goes out instead of +send+, or nil for nothing.
    def outgoing(send)
      case @name
      when :silent then acting? ? nil : send
      when :no_ack then acting? ? unacknowledged(send) : send
      when :skip_init then @scheduler.now - @started_at < @hold ? unacknowledged(send) : send
      else send
      end
    end

    # +send+ with no acknowledgment: an ACK goes nowhere, and a packet
    # that carries one goes with 0.
    def unacknowledged(send)
      pk = send.packet
      return send if pk.ack.zero?
      return nil if pk.ack?

      Transport::Send.new(Packet.new(pk.to_hash.except(:checksum).merge(ack: 0)), send.interface, send.to)
    end

    # reorder: after each new sequenced packet to a neighbor, or to an
    # interface's neighbors by multicast, a late copy of the one before
    # it, as if the network had held it back.
    def late_copy(send)
      pk = send.packet
      return if pk.sequence.zero?

      key = [send.interface, send.to]
      before = @late[key]
      return if before && before.sequence == pk.sequence

      @late[key] = pk
      return unless before

      @scheduler.after(0.001) do
        @output.call(Transport::Send.new(before, send.interface, send.to))
        act("#{before.opcode.to_s.upcase} #{before.sequence} again, after #{pk.sequence}")
      end
    end

    # flap: the network goes, then comes back, every +period+ seconds.
    def flap(present)
      prefix = @prefix || @networks.keys.first
      return unless prefix

      @dual.connect(prefix, present ? @networks.fetch(prefix) : nil)
      act("#{present ? 'gives back' : 'withdraws'} #{prefix}")
      @scheduler.after(@period) { flap(!present) }
    end
  end
end
