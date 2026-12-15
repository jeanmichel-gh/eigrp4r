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
require_relative '../support/wire'

# Each EIGRP::Behaviour against our Router on test/support/wire.rb, on a
# manual clock: what it did, against what RFC 7868 expects (the fault
# matrix's required column, in one process; step 6 runs them through
# eigrp4r-sim against eigrp4rd).
class Behaviours_Test < Test::Unit::TestCase
  include EIGRP

  US = '10.0.1.1'
  B = '10.0.1.2'
  # The behaviour's network, and ours.
  P = '192.0.2.0/24'
  MINE = '198.51.100.0/24'

  # Our Router and the behaviour on one link, each with a network on a
  # passive interface. Runs until both are up, or +limit+ seconds.
  def pair(script, us: {}, limit: 10, **options)
    @wire = Wire.new
    @wire.eigrp(:us, { 'e0' => [:link, US, {}], 'n' => [:us_n, '198.51.100.1', {}] }, passive: ['n'], **us)
    @wire.behaviour(:b, script, { 'e0' => [:link, B, {}], 'n' => [:b_n, '192.0.2.1', {}] }, passive: ['n'],
                                                                                             **options)
    %i[us b].each { @wire[_1].start }
    @wire[:us].network(MINE, 'n')
    @wire[:b].network(P, 'n')
    step(limit) { up? }
  end

  def us = @wire[:us]
  def up? = us.neighbors.any? { _1.address == B && _1.state == :up }

  # Runs in steps of 0.05 s until the block is true, at most +limit+
  # seconds; the time it became true, or nil.
  def step(limit)
    (limit / 0.05).ceil.times do
      return @wire.now if yield

      @wire.run(0.05)
    end
    yield ? @wire.now : nil
  end

  def acted(what = nil) = @wire.events(:b, Behaviour::Acted).select { what.nil? || _1.what.include?(what) }
  def downs = @wire.events(:us, Transport::NeighborDown)
  def sends(opcode) = @wire.events(:us, Dual::Send).select { _1.opcode == opcode }

  def test_every_script_has_its_test
    tested = public_methods.grep(/^test_[a-z_]+_\d/).map { _1.to_s[/^test_(.+)_\d/, 1].to_sym }
    assert_equal Behaviour::SCRIPTS.keys.sort, tested.uniq.sort
  end

  def test_an_unknown_script
    assert_raise(ArgumentError) { Behaviour.new(:nothing, scheduler: nil) }
  end

  # 5.3.1: silent, it goes at the hold time, 15 s after its last HELLO,
  # and its route with it.
  def test_silent_1
    up = pair(:silent, after: 2)
    assert_equal [[B, 'e0']], us.kernel[P]
    # The last packet we heard from b, to within a step.
    heard = up
    count = @wire.hops.count { _1.from == :b }
    seen = lambda do
      n = @wire.hops.count { _1.from == :b }
      heard = @wire.now if n > count
      count = n
      nil
    end
    quiet = step(3) { seen.call || acted.any? }
    assert_in_delta up + 2, quiet, 0.06
    gone = step(30) { seen.call || downs.any? }
    assert_equal [:hold_time_expired], downs.map(&:reason)
    assert_operator heard, :<=, quiet
    assert_in_delta heard + 15, gone, 0.1
    assert_nil us.kernel[P]
  end

  # 5.2: an UPDATE it never acknowledges goes 16 times in all, the first
  # send included (one send and 15 retransmissions), each RTO at most
  # 5 s, so the neighbor is reset at most 80 s after the first
  # (docs/transport.md, retries).
  def test_no_ack_1
    pair(:no_ack, after: 1)
    @wire.run(3)
    us.network('203.0.113.0/24', 'n')
    seq = us.transport.sequence
    t = @wire.now
    gone = step(100) { downs.any? }
    assert_equal [:retry_limit], downs.map(&:reason)
    tries = @wire.hops.select { _1.from == :us && _1.packet.sequence == seq }
    assert_equal Transport::SETTINGS[:retries], tries.size
    assert_operator gone - t, :<=, 80 + 0.1
    assert_nil us.kernel[P]
  end

  # 4.4.1: the QUERY is acknowledged and never answered: an SIA-QUERY at
  # half the active time, stuck at the whole, and the neighbor reset.
  def test_no_reply_1
    pair(:no_reply, us: { sia_time: 20 })
    @wire.run(3)
    us.network(MINE, nil)
    active = step(2) { us.dual.destination(MINE)&.active? }
    assert active, 'our route goes Active'
    assert @wire.hops.any? { _1.from == :b && _1.packet.ack.positive? }, 'the QUERY is acknowledged'
    sia = step(11) { sends(:sia_query).any? }
    assert_in_delta 10, sia - active, 0.2
    stuck = step(11) { @wire.events(:us, Dual::Stuck).any? }
    assert_in_delta 20, stuck - active, 0.2
    assert_equal [:stuck_in_active], downs.map(&:reason)
    assert acted('no reply').any?
  end

  # 4.4.1.1: each SIA-REPLY with ACTIVE gives another half-interval, up
  # to three SIA-QUERYs; stuck at twice the active time.
  def test_sia_reply_1
    pair(:sia_reply, us: { sia_time: 20 })
    @wire.run(3)
    us.network(MINE, nil)
    active = step(2) { us.dual.destination(MINE)&.active? }
    stuck = step(50) { @wire.events(:us, Dual::Stuck).any? }
    assert_equal 3, sends(:sia_query).size
    assert_equal 3, acted('an SIA-REPLY with ACTIVE').size
    assert_in_delta 40, stuck - active, 0.2
    assert_equal [:stuck_in_active], downs.map(&:reason)
  end

  # 5.3.2: other K-values, no adjacency.
  def test_k_mismatch_1
    assert_nil pair(:k_mismatch, limit: 30)
    assert_empty us.neighbors
    found = @wire.events(:us, Transport::Discard).flat_map(&:findings).map(&:name)
    assert_include found, :k_value_mismatch
    assert_nil us.kernel[P]
  end

  # 5.3.5: its routes come before it acknowledges our INIT; they are
  # kept out until it does (5.3.6), and it gets nothing from us but our
  # INIT until then.
  def test_skip_init_1
    up = pair(:skip_init, hold: 5)
    assert up
    assert_operator up, :>=, 5
    records = @wire.events(:us, Transport::Record).flat_map(&:findings).map(&:name)
    assert_include records, :update_from_pending
    pending = @wire.events(:us).take_while { !_1.is_a?(Transport::NeighborUp) }
    sequenced = pending.grep(Transport::Send).map(&:packet).select { _1.sequence.positive? }
    assert_operator sequenced.size, :>, 1, 'our INIT, sent again'
    assert sequenced.all?(&:init?), 'nothing but our INIT'
    assert_equal 1, sequenced.map(&:sequence).uniq.size
    assert pending.none? { _1.is_a?(Dual::Install) && _1.prefix == P }, 'kept out while pending'
    @wire.run(1)
    assert_equal [[B, 'e0']], us.kernel[P]
  end

  # 3.2: with a feasible successor left, the route never goes Active;
  # with none, it does, and comes back when the route is given back.
  def test_flap_1
    @wire = Wire.new
    @wire.eigrp(:us, { 'ub' => [:ub, US, {}], 'ug' => [:ug, '10.0.2.1', { delay: 100 }] })
    @wire.behaviour(:b, :flap, { 'ub' => [:ub, B, {}], 'n' => [:b_n, '192.0.2.1', {}] }, passive: ['n'],
                                                                                        after: 2, period: 3)
    @wire.eigrp(:g, { 'ug' => [:ug, '10.0.2.2', { delay: 100 }], 'n' => [:g_n, '192.0.2.2', {}] }, passive: ['n'])
    %i[us b g].each { @wire[_1].start }
    @wire[:b].network(P, 'n')
    @wire[:g].network(P, 'n')
    assert step(10) { us.kernel[P] == [[B, 'ub']] }
    withdrawn = step(10) { acted("withdraws #{P}").any? }
    @wire.run(0.5)
    assert_equal [['10.0.2.2', 'ug']], us.kernel[P], 'on the feasible successor'
    step(5) { acted("gives back #{P}").any? }
    @wire.run(0.5)
    assert_equal [[B, 'ub']], us.kernel[P], 'back on b'
    assert withdrawn
    assert_empty @wire.events(:us, Dual::Transition).select { _1.prefix == P && _1.to == :active }
    assert_empty sends(:query)
  end

  # With none, b goes Active itself and queries us; we have no feasible
  # successor, so we go Active too, owe no QUERY (b is the querier) and
  # reply; the route goes, and comes back with b's.
  def test_flap_2
    pair(:flap, after: 2, period: 3)
    assert_equal [[B, 'e0']], us.kernel[P]
    step(10) { acted("withdraws #{P}").any? }
    gone = step(2) { us.kernel[P].nil? }
    assert gone
    assert @wire.events(:us, Transport::Deliver).any? { _1.packet.opcode == :query }, 'b queries us'
    assert @wire.events(:us, Dual::Transition).any? { _1.prefix == P && _1.to == :active }
    assert sends(:reply).any?
    back = step(5) { us.kernel[P] }
    assert back
  end

  # 5.2: a late copy of a packet already taken is out of order, dropped
  # and not acknowledged; what came in order stands.
  def test_reorder_1
    pair(:reorder, after: 1)
    @wire.run(2)
    extra = %w[192.0.2.128/25 192.0.2.64/26 192.0.2.32/27]
    extra.each do |prefix|
      @wire[:b].network(prefix, 'n')
      @wire.run(1)
    end
    dropped = @wire.events(:us, Transport::Discard).select { _1.verdict == :drop }
    assert_operator dropped.size, :>=, 2
    assert dropped.all? { _1.findings.map(&:name) == [:out_of_order] }
    assert_operator acted('again').size, :>=, 2
    ([P] + extra).each { assert_equal [[B, 'e0']], us.kernel[_1], _1 }
    assert_empty downs
  end
end
