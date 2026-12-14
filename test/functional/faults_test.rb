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
require 'eigrp4r'

# Each Fault sent to our Router, in the state the entry names, under each
# receive policy: what it did, against what RFC 7868 expects (the fault
# matrix's required column, in one process; step 6 sends them over the
# wire, through eigrp4r-sim).
class Faults_Test < Test::Unit::TestCase
  include EIGRP

  AS = 100
  US = '10.0.1.1'
  PEER = '10.0.1.2'

  # The entries our receiver cannot be set up to meet yet, and why.
  NOT_REACHED = {
    auth_mismatch: 'Transport checks no authentication until step 7'
  }.freeze

  # Our Router on e0, and the events it emits.
  def receiver(policy)
    @events = []
    @scheduler = Runtime::Scheduler.new(Runtime::ManualClock.new)
    @router = Router.new(scheduler: @scheduler, as: AS, interfaces: { 'e0' => { address: US } },
                         output: ->(e) { @events << e }, policy: policy).start
  end

  def hear(packet, multicast: false, source: PEER)
    @router.receive(packet, interface: 'e0', source: source, multicast: multicast)
  end

  # The packets our Router sent the peer, from the +from+th event on.
  def sent(from = 0)
    @events.drop(from).grep(Transport::Send).map(&:packet).select { _1.is_a?(Packet) }
  end

  # The peer becomes a neighbor: its HELLO, our INIT, and in :up its
  # INIT, acknowledging ours (Figure 9); every packet our Router sends it
  # after is acknowledged.
  def bring(state)
    hear(Fault.hello(AS), multicast: true)
    ours = sent.find(&:init?)
    assert ours, 'our INIT UPDATE'
    return if state == :pending

    hear(Fault.init(AS, ack: ours.sequence))
    @scheduler.advance(0.5)
    acknowledge
    assert_equal :up, neighbor&.state
  end

  def acknowledge
    sent.reject { _1.sequence.zero? }.each { hear(Packet.new(opcode: :hello, as: AS, ack: _1.sequence)) }
  end

  def neighbor = @router.neighbors.find { _1.address == PEER }

  def inject(name, policy)
    receiver(policy)
    bring(Fault.state(name))
    Fault.before(name, as: AS).each { hear(_1, multicast: Fault.multicast?(name)) }
    mark = @events.size
    hear(Fault.wire(name, as: AS), multicast: Fault.multicast?(name), source: Fault.source(name) || PEER)
    @scheduler.advance(0.1)
    @events.drop(mark)
  end

  # What our Router did with it: the verdict, from its events.
  def verdict(after)
    d = after.grep(Transport::Discard).first
    return d.verdict if d

    after.grep(Transport::Record).empty? ? :accept : :record
  end

  def expected(name, policy)
    policy == :strict ? Validation::STRICT.fetch(name, Fault.expect(name)) : Fault.expect(name)
  end

  Validation::POLICIES.each do |policy|
    define_method(:"test_every_fault_#{policy}") do
      (Fault.names - NOT_REACHED.keys).each do |name|
        after = inject(name, policy)
        want = expected(name, policy)
        assert_equal want, verdict(after), "#{name} under #{policy}"
        found = (after.grep(Transport::Discard) + after.grep(Transport::Record)).flat_map(&:findings).map(&:name)
        assert_include found, name, "#{name} under #{policy}"
        check_effect(name, want, after)
      end
    end
  end

  # What each action does besides: RFC 7868's words for it.
  def check_effect(name, action, after)
    pk = Fault.build(name, as: AS)
    acked = sent.map(&:ack)
    case action
    when :record
      assert after.grep(Transport::Deliver).any?, "#{name}: taken"
    when :discard_and_ack
      assert after.grep(Transport::Deliver).empty?, "#{name}: nothing delivered"
      assert_include sent(@events.size - after.size).map(&:ack), pk.sequence, "#{name}: acknowledged again"
    when :drop, :discard, :ignore
      assert after.grep(Transport::Deliver).empty?, "#{name}: nothing delivered"
      if pk.is_a?(Packet) && !pk.sequence.zero? && Fault.before(name, as: AS).none? { _1.sequence == pk.sequence }
        assert_not_include acked, pk.sequence, "#{name}: not acknowledged"
      end
    when :no_adjacency
      assert after.grep(Transport::NeighborDown).any?, "#{name}: the neighbor goes"
      assert_nil neighbor, "#{name}: and stays gone"
    end
  end

  # The route of an UPDATE taken from an up neighbor is installed. One
  # from a pending neighbor is stored (Figure 9, step 3) and kept out of
  # DUAL until the neighbor is up (5.3.6); then it is installed.
  def test_what_the_record_cases_install
    inject(:ack_on_multicast, :rfc)
    assert_equal [[PEER, 'e0']], @router.kernel[Fault::ROUTE]
    inject(:sequence_reused, :rfc)
    assert_equal [[PEER, 'e0']], @router.kernel[Fault::OTHER_ROUTE]
    inject(:update_from_pending, :rfc)
    assert_nil @router.kernel[Fault::ROUTE]
    hear(Packet.new(opcode: :hello, as: AS, ack: sent.find(&:init?).sequence))
    @scheduler.advance(0.5)
    assert_equal :up, neighbor.state
    assert_equal [[PEER, 'e0']], @router.kernel[Fault::ROUTE]
  end

  def test_what_the_others_install
    %i[bad_tlv_length out_of_order not_in_cr_mode].each do |name|
      inject(name, :rfc)
      assert_nil @router.kernel[Fault::ROUTE], name
    end
  end

  def test_not_reached_is_explained
    NOT_REACHED.each_key { assert_include Fault.names, _1 }
  end
end
