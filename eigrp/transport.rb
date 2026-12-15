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

require 'eigrp/packet'
require 'eigrp/validation'
require 'eigrp/neighbor'

module EIGRP
  # The reliable transport and neighbor discovery of RFC 7868 5.2 and 5.3,
  # for one router. It holds no socket, thread or clock of its own: it
  # takes received octets through #receive, puts every timer on the
  # scheduler it is given, and hands what it does to +output+, one event
  # at a time:
  #
  #   Send          a packet to put on the wire, multicast or unicast
  #   Deliver       a received packet for the layer above (Dual), after
  #                 its acknowledgment is processed, with its sender
  #   NeighborNew   a neighbor found, pending until our INIT is acknowledged
  #   NeighborUp    that acknowledgment came (5.3.5)
  #   NeighborDown  a neighbor gone, with the reason
  #   Discard       a received packet not taken, with the findings
  #   Record        a received packet taken with findings to log
  #   Ignore        a received packet from no neighbor we know
  #
  # The layer above sends with #send_to (one neighbor) and #multicast (the
  # up neighbors of an interface). Each reliable packet takes the next
  # number of the router's one counter (6.5), which wraps to 1, never 0
  # (5.2). A neighbor has one packet in flight at a time: the next waits
  # for the acknowledgment of the one before (5.3.4, Figure 9).
  class Transport
    Send = Struct.new(:packet, :interface, :to) do
      def multicast?
        to == :multicast
      end

      def to_s
        "#{interface} > #{to}: #{packet}"
      end
    end
    Deliver = Struct.new(:packet, :neighbor)
    NeighborNew = Struct.new(:neighbor)
    NeighborUp = Struct.new(:neighbor)
    NeighborDown = Struct.new(:neighbor, :reason)
    Discard = Struct.new(:packet, :findings, :verdict, :interface, :source)
    Record = Struct.new(:packet, :findings, :interface, :source)
    Ignore = Struct.new(:packet, :reason, :interface, :source)

    # hello_interval  seconds between HELLOs (5.3.2: 5 by default)
    # hold_time       the Hold Time we advertise (three HELLO intervals)
    # rto_min, rto_max
    #                 the bounds of one try's retransmission timeout
    #                 (docs/design/eigrp.md: from 200 ms up to 5 s)
    # rto_factor      the RTO is this times the SRTT; RFC 7868 gives no
    #                 formula, so it is a setting
    # retries         transmissions of a packet in all, the first send
    #                 included, before the neighbor is reset with no
    #                 acknowledgment (16: one send and 15 retransmissions,
    #                 docs/transport.md)
    SETTINGS = { hello_interval: 5.0, hold_time: 15, rto_min: 0.2, rto_max: 5.0, rto_factor: 6.0,
                 retries: 16 }.freeze

    # K1 to K5 at 255 is a goodbye (6.7.7).
    GOODBYE_K = [255, 255, 255, 255, 255, 255].freeze

    attr_reader :as, :vrid, :k, :policy, :interfaces, :settings, :sequence

    # scheduler   a Runtime::Scheduler; its clock is the only time read
    # as          our autonomous system
    # interfaces  { name => our address on it }
    # output      called with each event
    # k           our six K-values
    # policy      the receive policy, one of Validation::POLICIES
    # auth        { name => Auth } for the interfaces that authenticate:
    #             each packet sent there is signed, and one received there
    #             that does not check is discarded (6.7.2). On the others
    #             a packet with an authentication TLV is discarded.
    def initialize(scheduler:, as:, interfaces:, output:, k: TLV::Parameter::DEFAULT_K, policy: :rfc, vrid: 0,
                   auth: {}, **settings)
      unknown = settings.keys - SETTINGS.keys
      raise ArgumentError, "unknown settings #{unknown.join(', ')}" unless unknown.empty?
      raise ArgumentError, "unknown receive policy #{policy.inspect}" unless Validation::POLICIES.include?(policy)

      @scheduler = scheduler
      @as = as
      @vrid = vrid
      @interfaces = interfaces.dup.freeze
      @output = output
      @k = k
      @policy = policy
      @auth = auth.compact.freeze
      @settings = SETTINGS.merge(settings).freeze
      @sequence = 0
      @neighbors = {}
      @timers = {}
      @hello_timers = {}
    end

    # A new HELLO interval or Hold Time, from the next HELLO on. A
    # neighbor reads the Hold Time from each HELLO, so none is reset.
    def update(**settings)
      changed = settings.slice(:hello_interval, :hold_time)
      raise ArgumentError, "only hello_interval and hold_time change while running, not #{(settings.keys - changed.keys).join(', ')}" unless changed.size == settings.size

      @settings = @settings.merge(changed).freeze
      self
    end

    # An interface's Auth, or nil for none, from the next packet sent or
    # received there on. A neighbor whose key no longer checks goes at
    # its Hold Time.
    def authenticate(interface, auth)
      raise ArgumentError, "unknown interface #{interface}" unless @interfaces.key?(interface)

      @auth = @auth.merge(interface => auth).compact.freeze
      self
    end

    def auth(interface) = @auth[interface]

    # The K-values of our HELLOs from the next one on, and those a
    # neighbor's HELLO is checked against: eigrp4r-sim's k_mismatch,
    # switched on while the neighbor runs.
    attr_writer :k

    # Takes +count+ sequence numbers off the one counter, as if packets
    # had gone under them, and answers the first. eigrp4r-sim sends a
    # fault's packets under them, outside every queue, so no packet of
    # ours reuses one.
    def reserve(count)
      first = next_sequence
      (count - 1).times { next_sequence }
      first
    end

    # The neighbors, pending and up, in the order they were found.
    def neighbors
      @neighbors.values
    end

    def neighbor(interface, address)
      @neighbors[[interface, address]]
    end

    # Starts the HELLOs on every interface, the first at once.
    def start
      @interfaces.each_key { |ifname| hello_loop(ifname) }
      self
    end

    # Stops the HELLOs, says goodbye on every interface (6.7.7), and
    # forgets every neighbor without a NeighborDown.
    def stop
      @hello_timers.each_value(&:cancel)
      @hello_timers.clear
      @interfaces.each_key { |ifname| emit(Send.new(hello(k: GOODBYE_K), ifname, :multicast)) }
      @neighbors.each_value { |nb| cancel_timers(nb) }
      @neighbors.clear
    end

    # Sends +packet+ (a Packet or its Hash) reliably to one neighbor, by
    # unicast, after the packets already queued to it. Returns its
    # sequence number.
    def send_to(neighbor, packet)
      seq = next_sequence
      neighbor.queue << Neighbor::Entry.new(build(packet, sequence: seq), nil, 0, false)
      flush(neighbor)
      seq
    end

    # Sends +packet+ reliably to every up neighbor on +interface+ (5.3.5:
    # a pending neighbor gets neither a QUERY nor an UPDATE). Returns its
    # sequence number, or nil when the interface has no up neighbor.
    #
    # One packet, one number, in each neighbor's queue, each neighbor
    # acknowledging it on its own (5.2). A neighbor still owed an earlier
    # packet is behind: the packet goes multicast to the others with the
    # CR-Flag, after a HELLO whose SEQUENCE TLV lists the ones behind,
    # which get it by unicast once they catch up (Figure 8). When every
    # neighbor is behind, nothing is multicast and each gets it by unicast
    # in its turn: 5.2 asks only that it be sent once the queues allow.
    def multicast(interface, packet)
      targets = @neighbors.values.select { |nb| nb.interface == interface && nb.up? }
      return nil if targets.empty?

      seq = next_sequence
      base = build(packet, sequence: seq)
      behind, ready = targets.partition(&:lagging?)
      targets.each { |nb| nb.queue << Neighbor::Entry.new(base, nil, 0, false) }
      return seq if ready.empty?

      flags = base.flags
      unless behind.empty?
        emit(Send.new(hello(tlvs: [{ type: :sequence, addresses: behind.map(&:address) },
                                   { type: :multicast_sequence, sequence: seq }]), interface, :multicast))
        flags += [:cr]
      end
      emit(Send.new(build(base, flags: flags, ack: 0), interface, :multicast))
      ready.each { |nb| sent(nb, nb.head, multicast: true) }
      seq
    end

    # Takes +neighbor+ down and forgets it, as the hold time would: DUAL
    # resets a neighbor stuck in Active (RFC 7868 4.4.1, option (b)). Its
    # next HELLO finds it again.
    def reset(neighbor, reason)
      down(neighbor, reason)
    end

    # A packet received on +interface+ from +source+; +multicast+ when it
    # came to 224.0.0.10 or FF02::A.
    def receive(octets, interface:, source:, multicast: false)
      octets = octets.encode if octets.is_a?(Packet)
      nb = @neighbors[[interface, source]]
      # An INIT repeats only an INIT: one with the number of a plain
      # UPDATE is a restart (5.3.3), as FRR's eigrpd sends them.
      last = nb&.last_sequence
      last = nil if nb && !nb.last_init && init?(octets)
      findings = Validation.check(octets, as: @as, vrids: [@vrid], k: @k, auth: @auth.fetch(interface, false),
                                          multicast: multicast, source: source,
                                          last_sequence: last, last_packet: last && nb.last_packet,
                                          neighbor: nb&.state,
                                          cr_mode: nb&.cr_mode)
      verdict = Validation.verdict(findings, @policy)
      pk = octets.bytesize >= Packet::SIZE ? Packet.new(octets) : octets
      case verdict
      when :discard, :ignore
        emit(Discard.new(pk, findings, verdict, interface, source))
      when :drop
        emit(Discard.new(pk, findings, verdict, interface, source))
        nb&.heard(nil, now) # 5.3.1: any packet
      when :no_adjacency
        emit(Discard.new(pk, findings, verdict, interface, source))
        down(nb, :k_value_mismatch) if nb
      when :discard_and_ack
        emit(Discard.new(pk, findings, verdict, interface, source))
        nb.heard(nil, now)
        nb.ack_owed = pk.sequence
        flush(nb)
      else
        recorded = findings.select { |f| f.action == :record }
        emit(Record.new(pk, recorded, interface, source)) unless recorded.empty?
        accept(pk, nb, interface, source, multicast)
      end
    end

    def now
      @scheduler.now
    end

    private

    # A packet out of an interface that authenticates goes signed.
    def emit(event)
      if event.is_a?(Send) && (a = @auth[event.interface])
        event = Send.new(a.sign(event.packet, source: @interfaces.fetch(event.interface)), event.interface, event.to)
      end
      @output.call(event)
    end

    # Whether octets that may not be a whole packet carry the INIT-Flag.
    def init?(octets)
      octets.bytesize >= Packet::SIZE && octets.byteslice(4, 4).unpack1('N') & Packet::FLAGS[:init] != 0
    end

    def next_sequence
      @sequence = @sequence == 0xffff_ffff ? 1 : @sequence + 1
    end

    # A packet from our settings, with the header fields given.
    def build(packet, **fields)
      h = packet.is_a?(Packet) ? packet.to_hash : packet.dup
      h.delete(:checksum)
      Packet.new(h.merge(as: @as, vrid: @vrid).merge(fields))
    end

    def hello(k: @k, tlvs: [], ack: 0)
      tlvs = [{ type: :parameter, k: k, hold_time: @settings[:hold_time] }, { type: :software_version }] + tlvs
      build({ opcode: :hello, tlvs: tlvs }, ack: ack)
    end

    def hello_loop(ifname)
      emit(Send.new(hello, ifname, :multicast))
      @hello_timers[ifname] = @scheduler.after(@settings[:hello_interval]) { hello_loop(ifname) }
    end

    def accept(pk, nb, interface, source, multicast)
      if nb.nil?
        return discover(pk, interface, source) if pk.opcode == :hello && !pk.ack?

        return emit(Ignore.new(pk, :unknown_neighbor, interface, source))
      end
      return down(nb, :goodbye) if pk.goodbye?

      if pk.init? && pk.sequence != 0 && nb.last_sequence
        # 5.3.3: an INIT from a neighbor that had sent us one before went
        # down and came back up before we saw it go.
        down(nb, :peer_restart)
        nb = found(interface, source, nb.hold_time)
      end
      nb.heard(pk.opcode == :hello ? pk.tlv(:parameter)&.hold_time : nil, now)
      # The acknowledgment first, then the contents (docs/design/eigrp.md);
      # a multicast packet's clears no queue.
      acknowledged(nb, pk.ack) if pk.ack != 0 && !multicast
      if pk.opcode == :hello
        conditional_receive(nb, pk, interface) unless pk.ack?
      else
        if pk.sequence != 0
          nb.last_sequence = pk.sequence
          nb.last_packet = pk
          nb.last_init = pk.init?
          nb.ack_owed = pk.sequence
          nb.leave_cr
        end
        emit(Deliver.new(pk, nb))
      end
      flush(nb) if @neighbors[[nb.interface, nb.address]].equal?(nb)
    end

    # 5.3.3 and 5.3.5: a HELLO from a neighbor not known puts it in the
    # table, pending, and it gets our INIT UPDATE by unicast, with no
    # topology. Figure 9, step 2: an expedited HELLO goes out too.
    def discover(pk, interface, source)
      return if pk.goodbye?

      nb = found(interface, source, pk.tlv(:parameter)&.hold_time || @settings[:hold_time])
      emit(Send.new(hello, interface, :multicast))
      flush(nb)
    end

    def found(interface, source, hold_time)
      nb = Neighbor.new(address: source, interface: interface, hold_time: hold_time, now: now,
                        rto: @settings[:rto_max])
      @neighbors[[interface, source]] = nb
      emit(NeighborNew.new(nb))
      nb.init_sequence = next_sequence
      nb.queue << Neighbor::Entry.new(build({ opcode: :update, flags: [:init] }, sequence: nb.init_sequence), nil, 0,
                                      false)
      hold_check(nb)
      nb
    end

    # 6.7.3: a neighbor the SEQUENCE TLV lists does not enter CR-Mode; the
    # others do, for the sequence the MULTICAST_SEQUENCE TLV names. The
    # paragraph after Figure 8 says the reverse of B; docs/transport.md
    # gives why we read it as a wording error.
    def conditional_receive(nb, pk, interface)
      list = pk.tlv(:sequence)
      return unless list.respond_to?(:addresses)

      if list.addresses.include?(@interfaces[interface])
        nb.leave_cr
      else
        nb.enter_cr(pk.tlv(:multicast_sequence)&.sequence)
      end
    end

    # The acknowledgment of the packet in flight to +nb+ takes it off the
    # queue. Any other acknowledgment number is not for a packet we wait
    # on and changes nothing. The acknowledgment of our INIT brings a
    # pending neighbor up (5.3.5).
    def acknowledged(nb, ack)
      e = nb.head
      return unless e&.sent_at && e.sequence == ack

      nb.queue.shift
      @timers.delete(nb)&.cancel
      # Karn: a packet sent more than once gives no round trip.
      nb.sample(now - e.sent_at, factor: @settings[:rto_factor], min: @settings[:rto_min],
                                 max: @settings[:rto_max]) if e.tries == 1
      return unless nb.pending? && ack == nb.init_sequence

      nb.up!(now)
      emit(NeighborUp.new(nb))
    end

    # Puts the head of +nb+'s queue on the wire if it has not gone yet,
    # carrying the acknowledgment owed; else sends the acknowledgment owed
    # alone, a HELLO with no TLV (6.5: "decoded as an ACK packet").
    def flush(nb)
      e = nb.head
      if e && e.sent_at.nil?
        transmit(nb, e)
      elsif nb.ack_owed
        emit(Send.new(build({ opcode: :hello }, ack: nb.ack_owed), nb.interface, nb.address))
        nb.ack_owed = nil
      end
    end

    def transmit(nb, e)
      emit(Send.new(build(e.packet, ack: nb.ack_owed || 0), nb.interface, nb.address))
      nb.ack_owed = nil
      sent(nb, e, multicast: false)
    end

    def sent(nb, e, multicast:)
      e.sent_at = now
      e.tries += 1
      e.multicast = multicast
      @timers.delete(nb)&.cancel
      @timers[nb] = @scheduler.after(nb.rto) { retransmit(nb, e) }
    end

    # The RTO ran out on +e+: send it again by unicast, with the same
    # number, or reset the neighbor after the last try.
    def retransmit(nb, e)
      @timers.delete(nb)
      return unless nb.head.equal?(e)
      return down(nb, :retry_limit) if e.tries >= @settings[:retries]

      transmit(nb, e)
    end

    # 5.3.1: when the Hold Time runs out the neighbor is gone. One timer,
    # moved on when it fires early.
    def hold_check(nb)
      @scheduler.at(nb.expires_at) do
        next unless @neighbors[[nb.interface, nb.address]].equal?(nb)

        nb.expired?(now) ? down(nb, :hold_time_expired) : hold_check(nb)
      end
    end

    def down(nb, reason)
      return unless @neighbors[[nb.interface, nb.address]].equal?(nb)

      @neighbors.delete([nb.interface, nb.address])
      cancel_timers(nb)
      emit(NeighborDown.new(nb, reason))
    end

    def cancel_timers(nb)
      @timers.delete(nb)&.cancel
    end
  end
end
