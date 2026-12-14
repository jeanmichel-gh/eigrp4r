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

require 'test/unit'
require_relative '../support/wire'

# EIGRP::Transport on a manual clock: RFC 7868 5.2 and 5.3, and
# docs/design/eigrp.md, "EIGRP::Neighbor and EIGRP::Transport". Routers
# talk through test/support/wire.rb, as octets; the ones driven by hand
# get packets built here.
class Transport_Test < Test::Unit::TestCase
  include EIGRP

  A = '10.0.0.1'
  B = '10.0.0.2'
  C = '10.0.0.3'
  D = '10.0.0.4'

  ROUTE = { type: :ipv4_internal, next_hop: '0.0.0.0', delay: 100, bandwidth: 256, prefix: '10.9.0.0/16' }.freeze

  def lan(*names)
    w = Wire.new
    names.each_with_index { |n, i| w.router(n, { 'eth0' => [:lan, "10.0.0.#{i + 1}"] }) }
    w
  end

  # Two routers up, and the wire's record of it cleared.
  def pair
    w = lan(:a, :b)
    w[:a].start
    w[:b].start
    w.run(1)
    w.hops.clear
    w
  end

  def kinds(events)
    events.map { |e| e.class.name.split('::').last.to_sym }
  end

  # One transport driven by hand: what it emits, with each neighbor's
  # state as it was then.
  class Hand
    include EIGRP
    attr_reader :t, :out, :scheduler

    def initialize(**options)
      @scheduler = Runtime::Scheduler.new(Runtime::ManualClock.new)
      @out = []
      @t = Transport.new(scheduler: @scheduler, as: 100, interfaces: { 'eth0' => A },
                         output: ->(e) { @out << [e, e.respond_to?(:neighbor) ? e.neighbor.state : nil] }, **options)
    end

    def from(source, multicast: false, **fields)
      pk = Packet.new({ as: 100 }.merge(fields))
      @t.receive(pk.encode, interface: 'eth0', source: source, multicast: multicast)
    end

    def hello(source = B, **fields)
      from(source, multicast: true, opcode: :hello, tlvs: [{ type: :parameter }], **fields)
    end

    def events(type = nil)
      list = @out.map(&:first)
      type ? list.grep(type) : list
    end

    def sends
      events(Transport::Send)
    end

    def clear
      @out.clear
    end

    def neighbor
      @t.neighbors.first
    end
  end

  # --- sequence numbers --------------------------------------------------

  # 6.5: one counter per sender, for unicast and multicast alike; 5.2: it
  # wraps to one, never zero.
  def test_one_counter_that_wraps_to_one
    h = Hand.new
    h.hello
    assert_equal 1, h.neighbor.init_sequence
    h.t.instance_variable_set(:@sequence, 0xffff_ffff)
    h.hello(C)
    assert_equal 1, h.t.neighbor('eth0', C).init_sequence
  end

  # eigrp4r-sim's faults go under numbers taken off the counter; the
  # next packet goes past them.
  def test_reserve_takes_numbers_off_the_counter
    h = Hand.new
    h.hello
    assert_equal 1, h.neighbor.init_sequence
    assert_equal 2, h.t.reserve(3)
    h.hello(C)
    assert_equal 5, h.t.neighbor('eth0', C).init_sequence
  end

  # eigrp4r-sim's k_mismatch, switched on: our HELLOs carry the new
  # K-values, and a neighbor's are checked against them.
  def test_k_changed_while_running
    h = Hand.new
    h.t.start
    h.t.k = [1, 1, 1, 0, 0, 0]
    h.scheduler.advance(5)
    assert_equal [1, 1, 1, 0, 0, 0], h.sends.last.packet.tlv(:parameter).k
    h.clear
    h.hello
    assert_equal [:k_value_mismatch], h.events(Transport::Discard).flat_map(&:findings).map(&:name)
  end

  # --- the INIT exchange, Figure 9 ---------------------------------------

  def test_two_routers_come_up
    w = lan(:a, :b)
    w[:a].start
    w[:b].start
    w.run(1)
    [[:a, B], [:b, A]].each do |r, peer|
      assert_equal %i[NeighborNew Deliver NeighborUp], kinds(w.events(r).grep_v(Transport::Send)), r
      nb = w.neighbor(r, peer)
      assert nb.up?
      assert_empty nb.queue
      assert_equal 1, nb.last_sequence
    end
    init = w.hops.find { |h| h.packet.init? }
    assert_false init.multicast, '5.3.5: the INIT UPDATE is unicast'
    assert_empty init.packet.tlvs, '5.3.3: no topology information'
  end

  # 5.3.5: a HELLO from a new neighbor puts it in the table, pending, and
  # our INIT goes to it by unicast; Figure 9 (2): an expedited HELLO too.
  def test_a_new_neighbor_is_pending_and_gets_our_init
    h = Hand.new
    h.hello
    assert_equal :pending, h.neighbor.state
    assert_equal [:NeighborNew], kinds(h.events.grep_v(Transport::Send))
    hello, init = h.sends
    assert_equal [:hello, :multicast], [hello.packet.opcode, hello.to]
    assert_equal [:update, [:init], 1, B], [init.packet.opcode, init.packet.flags, init.packet.sequence, init.to]
  end

  # The design's first INIT test: an UPDATE that carries the
  # acknowledgment of our INIT brings the neighbor up before its contents
  # are delivered, so Dual (step 3) takes its routes at once.
  def test_an_update_that_completes_init_delivers_with_the_neighbor_up
    h = Hand.new
    h.hello
    h.clear
    h.from(B, opcode: :update, flags: [:init], sequence: 10, ack: 1, tlvs: [ROUTE])
    got = h.out.reject { |e, _| e.is_a?(Transport::Send) }.map { |e, state| [kinds([e]).first, state] }
    assert_equal [%i[NeighborUp up], %i[Deliver up]], got
    assert_equal ['10.9.0.0/16'], h.events(Transport::Deliver).first.packet.tlvs.first.to_hash[:prefix].then { Array(_1) }
  end

  # The second: routes from a neighbor still pending are delivered with
  # it pending (Dual stores them and keeps them out, 5.3.6), and it comes
  # up only on the acknowledgment of our INIT.
  def test_routes_without_completing_init_are_delivered_pending
    h = Hand.new
    h.hello
    h.from(B, opcode: :update, flags: [:init], sequence: 10, tlvs: [ROUTE])
    h.from(B, opcode: :update, sequence: 11, tlvs: [ROUTE])
    got = h.out.reject { |e, _| e.is_a?(Transport::Send) }.map { |e, state| [kinds([e]).first, state] }
    assert_equal [%i[NeighborNew pending], %i[Deliver pending], [:Record, nil], %i[Deliver pending]], got
    assert_equal [:update_from_pending], h.events(Transport::Record).first.findings.map(&:name)
    h.clear
    h.from(B, opcode: :hello, ack: 1)
    assert_equal [:NeighborUp], kinds(h.events.grep_v(Transport::Send))
  end

  # The third: a multicast packet's acknowledgment clears no queue (5.2).
  def test_a_multicast_acknowledgment_clears_no_queue
    h = Hand.new
    h.hello
    h.from(B, multicast: true, opcode: :update, flags: [:init], sequence: 10, ack: 1)
    assert_equal [:ack_on_multicast], h.events(Transport::Record).first.findings.map(&:name)
    assert_equal :pending, h.neighbor.state
    assert_equal 1, h.neighbor.head.sequence
  end

  # Figure 9 (6) and (7): a lost acknowledgment brings the packet again,
  # which is a duplicate, dropped and acknowledged again.
  def test_a_duplicate_is_acknowledged_again
    h = Hand.new
    h.hello
    h.from(B, opcode: :update, flags: [:init], sequence: 10, ack: 1)
    h.from(B, opcode: :update, sequence: 11)
    h.clear
    h.from(B, opcode: :update, sequence: 11)
    assert_equal [:discard_and_ack], h.events(Transport::Discard).map(&:verdict)
    assert_empty h.events(Transport::Deliver)
    ack = h.sends.last.packet
    assert ack.ack?
    assert_equal 11, ack.ack
  end

  # 6.5: FRR's eigrpd sends a REPLY under the number of the UPDATE before
  # it (docs/interop.md). Another packet is no retransmission: it is
  # delivered and acknowledged, and recorded.
  def test_a_number_used_again_for_another_packet_is_taken
    h = Hand.new
    h.hello
    h.from(B, opcode: :update, flags: [:init], sequence: 10, ack: 1)
    h.from(B, opcode: :update, flags: [:eot], sequence: 11)
    h.clear
    h.from(B, opcode: :reply, sequence: 11)
    assert_empty h.events(Transport::Discard)
    assert_equal [:reply], h.events(Transport::Deliver).map { _1.packet.opcode }
    assert_equal [[:sequence_reused]], h.events(Transport::Record).map { |e| e.findings.map(&:name) }
    assert_equal 11, h.sends.last.packet.ack
    h.clear
    h.from(B, opcode: :reply, sequence: 11)
    assert_equal [:discard_and_ack], h.events(Transport::Discard).map(&:verdict), 'the REPLY again is a duplicate'
  end

  # 5.2: a packet older than the last taken is out of order, dropped and
  # not acknowledged; 6.5: a gap is not (the counter is the sender's, for
  # all its neighbors).
  def test_out_of_order_is_dropped_unacknowledged
    h = Hand.new
    h.hello
    h.from(B, opcode: :update, flags: [:init], sequence: 10, ack: 1)
    h.from(B, opcode: :update, sequence: 13)
    h.clear
    h.from(B, opcode: :update, sequence: 12)
    assert_equal [:drop], h.events(Transport::Discard).map(&:verdict)
    assert_empty h.sends
    assert_equal 13, h.neighbor.last_sequence
  end

  # Figure 9: a packet queued to a neighbor waits for the acknowledgment
  # of the one before it, and then carries the acknowledgment owed.
  def test_one_packet_in_flight_and_a_piggybacked_ack
    h = Hand.new
    h.hello
    nb = h.neighbor
    h.clear
    seq = h.t.send_to(nb, { opcode: :update, tlvs: [ROUTE] })
    assert_equal 2, seq
    assert_empty h.sends, 'behind the INIT'
    h.from(B, opcode: :update, flags: [:init], sequence: 10, ack: 1)
    update = h.sends.find { |s| s.packet.opcode == :update }
    assert_equal [2, 10], [update.packet.sequence, update.packet.ack]
    assert_false h.sends.any? { |s| s.packet.ack? }, 'no separate ACK'
  end

  # 5.3.3: an INIT from a neighbor that had sent us one is a neighbor that
  # went down and came back.
  def test_a_new_init_resets_the_neighbor
    h = Hand.new
    h.hello
    h.from(B, opcode: :update, flags: [:init], sequence: 10, ack: 1)
    h.clear
    h.from(B, opcode: :update, flags: [:init], sequence: 1)
    assert_equal %i[NeighborDown NeighborNew Deliver], kinds(h.events.grep_v(Transport::Send))
    assert_equal :peer_restart, h.events(Transport::NeighborDown).first.reason
    assert_equal :pending, h.neighbor.state
  end

  # What FRR's eigrpd 10.5.1 did in test/interop: after an UPDATE with
  # sequence 2 it restarted the adjacency with an INIT, also sequence 2.
  # An INIT repeats only an INIT; this one is a restart, not a duplicate.
  def test_an_init_with_the_number_of_a_plain_update_is_a_restart
    h = Hand.new
    h.hello
    h.from(B, opcode: :update, flags: [:init], sequence: 1)
    h.from(B, opcode: :update, sequence: 2)
    h.clear
    h.from(B, opcode: :update, flags: [:init], sequence: 2, ack: 1)
    assert_empty h.events(Transport::Discard)
    assert_equal [:peer_restart], h.events(Transport::NeighborDown).map(&:reason)
    h.clear
    h.from(B, opcode: :update, flags: [:init], sequence: 2)
    assert_equal [:discard_and_ack], h.events(Transport::Discard).map(&:verdict), 'its repeat is a duplicate'
  end

  # --- retransmission ----------------------------------------------------

  # Figure 9 (7): the packet comes again "5 seconds later", before any
  # round trip is measured; with the same number, by unicast.
  def test_the_first_retransmission_after_five_seconds
    w = lan(:a, :b)
    w.lose { |hop| hop.from == :a && hop.packet.init? }
    w[:a].start
    w[:b].start
    w.run(1)
    assert w.neighbor(:a, B).pending?
    inits = -> { w.hops.select { |hop| hop.from == :a && hop.packet.init? } }
    assert_equal 1, inits.call.size
    w.run(4.0)
    assert_equal 1, inits.call.size
    w.run(0.1)
    assert_equal 2, inits.call.size
    assert_equal inits.call[0].packet.sequence, inits.call[1].packet.sequence
    w.run(0.1)
    assert w.neighbor(:a, B).up?
  end

  # A packet never acknowledged goes 16 times in all, the first send
  # included (one send and 15 retransmissions); with the RTO at its 5 s
  # cap the last goes at 75 s and the neighbor is reset at 80 s.
  def test_sixteen_tries_then_reset
    w = lan(:a, :b)
    w.lose(1000) { |hop| hop.from == :b && hop.packet.ack != 0 }
    w[:a].start
    w[:b].start
    w.run(79.9)
    assert_empty w.events(:a, Transport::NeighborDown)
    w.run(0.2)
    assert_equal [:retry_limit], w.events(:a, Transport::NeighborDown).map(&:reason)
    inits = w.hops.select { |hop| hop.from == :a && hop.packet.init? }
    assert_equal 16, inits.count { |hop| hop.packet.sequence == inits.first.packet.sequence }
  end

  # The SRTT from round trips, the RTO six times it within 200 ms and 5 s.
  def test_the_rto_follows_the_round_trip
    w = Wire.new(delay: 0.1)
    w.router(:a, { 'eth0' => [:lan, A] })
    w.router(:b, { 'eth0' => [:lan, B] })
    w[:a].start
    w[:b].start
    w.run(1)
    nb = w.neighbor(:a, B)
    assert_in_delta 0.2, nb.srtt, 1e-9
    assert_in_delta 1.2, nb.rto, 1e-9
    nb.sample(0.001, factor: 6, min: 0.2, max: 5) while nb.srtt > 0.01
    assert_equal 0.2, nb.rto
    nb.sample(10, factor: 6, min: 0.2, max: 5)
    assert_equal 5, nb.rto
  end

  # Karn: the acknowledgment of a packet sent twice is no round trip.
  def test_a_retransmitted_packet_gives_no_sample
    w = lan(:a, :b)
    w.lose { |hop| hop.from == :a && hop.packet.init? }
    w[:a].start
    w[:b].start
    w.run(6)
    assert w.neighbor(:a, B).up?
    assert_nil w.neighbor(:a, B).srtt
  end

  # --- hold time and goodbye ---------------------------------------------

  # 5.3.1: with nothing heard for the Hold Time, the neighbor is gone.
  # A new HELLO interval and Hold Time, from the next HELLO on, and no
  # neighbor reset: B takes the Hold Time from each HELLO.
  def test_a_new_hello_interval_and_hold_time
    w = pair
    w[:a].update(hello_interval: 2, hold_time: 40)
    w.run(5.5)
    w.hops.clear
    w.run(10)
    assert_equal 5, w.hops.count { _1.from == :a }, 'a HELLO every 2 s'
    w.lose(1000) { |hop| hop.from == :a }
    w.run(38)
    assert_empty w.events(:b, Transport::NeighborDown)
    w.run(3)
    assert_equal [:hold_time_expired], w.events(:b, Transport::NeighborDown).map(&:reason)
    e = assert_raise(ArgumentError) { w[:a].update(rto_max: 1) }
    assert_equal 'only hello_interval and hold_time change while running, not rto_max', e.message
  end

  def test_hold_time_expires
    w = pair
    w.lose(1000) { |hop| hop.from == :b }
    w.run(13.9)
    assert_empty w.events(:a, Transport::NeighborDown)
    w.run(1.2)
    assert_equal [:hold_time_expired], w.events(:a, Transport::NeighborDown).map(&:reason)
  end

  # 5.3.1: HELLOs keep it, any packet resets the Hold Time.
  def test_hellos_keep_the_neighbor
    w = pair
    w.run(120)
    assert_empty w.events(:a, Transport::NeighborDown)
    assert w.neighbor(:a, B).up?
  end

  # 6.7.7: a goodbye takes the neighbor down at once.
  def test_goodbye
    w = pair
    w[:b].stop
    w.run(0.1)
    assert_equal [:goodbye], w.events(:a, Transport::NeighborDown).map(&:reason)
  end

  # --- what Validation refuses -------------------------------------------

  def test_k_value_mismatch_forms_no_neighbor
    h = Hand.new
    h.hello(tlvs: [{ type: :parameter, k: [1, 1, 1, 0, 0, 0] }])
    assert_empty h.t.neighbors
    assert_equal [:no_adjacency], h.events(Transport::Discard).map(&:verdict)
  end

  def test_another_as_is_ignored
    h = Hand.new
    h.hello(as: 7)
    assert_empty h.t.neighbors
    assert_equal [:ignore], h.events(Transport::Discard).map(&:verdict)
  end

  def test_a_packet_from_no_neighbor_is_ignored
    h = Hand.new
    h.from(B, opcode: :update, sequence: 3)
    assert_equal [:unknown_neighbor], h.events(Transport::Ignore).map(&:reason)
  end

  def test_unknown_settings_are_refused
    assert_raise(ArgumentError) { Hand.new(retry: 3) }
    assert_raise(ArgumentError) { Hand.new(policy: :loose) }
  end

  # --- multicast, Figures 7 and 8 ----------------------------------------

  def lan4
    w = lan(:a, :b, :c, :d)
    %i[a b c d].each { |r| w[r].start }
    w.run(1)
    w.hops.clear
    w
  end

  # 5.3.5: a pending neighbor gets no UPDATE or QUERY.
  def test_multicast_skips_pending_neighbors
    h = Hand.new
    h.hello
    assert_nil h.t.multicast('eth0', { opcode: :update })
    h.from(B, opcode: :hello, ack: 1)
    assert_equal 2, h.t.multicast('eth0', { opcode: :update })
  end

  # Figure 7: one multicast, one number, each neighbor acknowledging it.
  def test_figure_7
    w = lan4
    seq = w[:a].multicast('eth0', { opcode: :update, tlvs: [ROUTE] })
    w.run(0.1)
    sent = w.hops.select { |hop| hop.from == :a && hop.packet.opcode == :update }
    assert_equal [true] * 3, sent.map(&:multicast)
    %w[10.0.0.2 10.0.0.3 10.0.0.4].each { |addr| assert_empty w.neighbor(:a, addr).queue }
    %i[b c d].each { |r| assert_equal seq, w.neighbor(r, A).last_sequence }
  end

  # Figure 8: B's acknowledgment of 100 is lost; 101 goes multicast with
  # the CR-Flag after a HELLO listing B, which drops it; B gets 100 again
  # as a duplicate and 101 by unicast; every queue ends empty, and each
  # router takes each packet once.
  def test_figure_8_conditional_receive
    w = lan4
    w.lose { |hop| hop.from == :b && hop.packet.ack != 0 }
    first = w[:a].multicast('eth0', { opcode: :update, tlvs: [ROUTE] })
    w.run(0.1)
    assert_equal [first], w.neighbor(:a, B).queue.map(&:sequence)
    w.hops.clear
    second = w[:a].multicast('eth0', { opcode: :update, tlvs: [ROUTE] })
    seqhello, cr = w.hops.select { |hop| hop.from == :a && hop.to == :b }.map(&:packet)
    assert_equal [B], seqhello.tlv(:sequence).addresses
    assert_equal second, seqhello.tlv(:multicast_sequence).sequence
    assert cr.cr?
    assert_equal [first, second], w.neighbor(:a, B).queue.map(&:sequence)
    assert_equal [1, 0], w.neighbor(:a, B).queue.map(&:tries), 'B\'s copy of 101 waits for 100'
    w.run(0.1)
    assert_equal [:not_in_cr_mode], w.events(:b, Transport::Discard).flat_map { _1.findings.map(&:name) }
    %i[c d].each { |r| assert_equal second, w.neighbor(r, A).last_sequence }
    w.run(10)
    %w[10.0.0.2 10.0.0.3 10.0.0.4].each { |addr| assert_empty w.neighbor(:a, addr).queue, addr }
    again = w.hops.select { |hop| hop.from == :a && hop.to == :b && hop.packet.opcode == :update }
    assert_equal [[first, false], [second, false]], again.drop(1).map { [_1.packet.sequence, _1.multicast] }
    assert_false again.drop(1).any? { _1.packet.cr? }, 'the unicast copies carry no CR-Flag'
    %i[b c d].each do |r|
      assert_equal [first, second], w.events(r, Transport::Deliver).map { _1.packet.sequence }.last(2), r
    end
  end

  # Every neighbor behind: nothing is multicast, each gets it by unicast
  # in turn.
  def test_every_neighbor_behind
    w = pair
    w.lose { |hop| hop.from == :b && hop.packet.ack != 0 }
    first = w[:a].multicast('eth0', { opcode: :update })
    w.run(0.1)
    w.hops.clear
    second = w[:a].multicast('eth0', { opcode: :update })
    assert_empty w.hops, 'nothing on the wire yet'
    w.run(10)
    assert_equal [first, second], w.hops.select { _1.from == :a && _1.packet.opcode == :update }.map { _1.packet.sequence }
    assert_empty w.neighbor(:a, B).queue
  end

  # For DUAL's stuck neighbor (4.4.1, option (b)): reset takes it down
  # with the reason given, and its next HELLO finds it again.
  def test_reset
    w = pair
    nb = w.neighbor(:a, B)
    assert_equal :up, nb.state
    w[:a].reset(nb, :stuck_in_active)
    assert_equal [:stuck_in_active], w.events(:a, Transport::NeighborDown).map(&:reason)
    assert_nil w.neighbor(:a, B)
    w.run(10)
    assert_equal :up, w.neighbor(:a, B).state
  end
end
