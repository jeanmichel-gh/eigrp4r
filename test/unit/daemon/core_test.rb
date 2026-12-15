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
require_relative '../../support/core_pair'

# eigrp4rd's Core on a manual clock: two of them on one link, each
# with a passive loopback, their packets carried by hand. What the API
# answers, the events and the sends.
class Core_Test < Test::Unit::TestCase
  include EIGRP
  include EIGRP::Daemon

  def setup
    @pair = CorePair.new
    @a = @pair.a
    @b = @pair.b
    @sent = @pair.sent
  end

  def start = @pair.start

  def carry(...) = @pair.carry(...)

  def test_neighbors_up_and_routes_learned
    start
    nb = @a.neighbors.first
    assert_equal({ address: '10.0.12.2', interface: 'e0', state: 'up', queue: 0 }, nb.slice(:address, :interface, :state, :queue))
    assert_operator nb[:hold_left], :<=, 3
    assert_equal [{ prefix: '192.0.2.2/32', next_hops: [{ via: '10.0.12.2', interface: 'e0' }] }], @a.routes
    t = @a.topology('192.0.2.2/32').first
    assert_equal({ prefix: '192.0.2.2/32', state: 'passive', origin: nil, fd: 30_720, successors: ['10.0.12.2'],
                   replies_awaited: [] }, t.except(:paths))
    assert_equal [{ via: '10.0.12.2', interface: 'e0', rd: 28_160, cd: 30_720, external: false, feasible: true }],
                 t[:paths].map { _1.except(:reported, :computed) }
    link = { mtu: 1500, reliability: 255, load: 1 }
    assert_equal [[{ delay: 2560, bandwidth: 25_600, hop_count: 0, **link },
                   { delay: 5120, bandwidth: 25_600, hop_count: 1, **link }]],
                 t[:paths].map { _1.values_at(:reported, :computed) }, 'the vectors, as received and one hop further' 
    assert_equal %w[10.0.12.0/24 192.0.2.1/32 192.0.2.2/32], @a.topology.map { _1[:prefix] }.sort
    assert_raise(ArgumentError) { @a.topology('10.9.9.0/24') }
  end

  def test_a_passive_interface_sends_nothing_but_is_advertised
    start
    assert_equal ['e0'], @sent[@a].map(&:interface).uniq
    path = @b.topology('192.0.2.1/32').first[:paths].first
    assert_equal({ via: '10.0.12.1', rd: 28_160 }, path.slice(:via, :rd))
  end

  def test_interfaces
    start
    e0, lo = @a.interfaces
    assert_equal({ name: 'e0', address: '10.0.12.1/24', bandwidth: 100_000, delay: 10, mtu: 1500, passive: false, authentication: nil,
                   hello_interval: 1, hold_time: 3, neighbors: ['10.0.12.2'], pending_packets: 0 }, e0)
    assert_equal [true, nil, []], [lo[:passive], lo[:hello_interval], lo[:neighbors]]
  end

  def test_events_neighbor_before_its_routes_move
    start
    assert_equal %w[pending up], @a.events.since(0).select { _1.kind == :neighbor }.map { _1.data[:state] }
    mark = @b.events.seq
    @pair.stop(@a)
    after = @b.events.since(mark)
    down = after.index { _1.kind == :neighbor }
    assert_equal 'goodbye', after[down].data[:reason]
    assert_equal :warn, after[down].level
    moved = after.index { _1.kind == :route && _1.data[:prefix] == '192.0.2.1/32' }
    assert_operator down, :<, moved
    assert_equal [], @b.routes
  end

  def test_route_events_quiet_when_passive
    start
    routes = @a.events.since(0).select { _1.kind == :route }
    assert routes.select { _1.data[:transition] }.all? { _1.level == :debug }
    assert_equal ['192.0.2.2/32 via 10.0.12.2 on e0'], routes.select { _1.data.key?(:next_hops) }.map(&:message)
  end

  # Two routers never query: each one's only neighbor is the one gone.
  # So DUAL's messages are given to the Core as DUAL would emit them.
  def test_queries_replies_and_sia_are_dual_events_and_updates_are_not
    nb = Struct.new(:address).new('10.0.12.2')
    mark = @a.events.seq
    @a.send(:output, Dual::Send.new(:query, 'e0', [{ prefix: '10.9.0.0/24' }]))
    @a.send(:output, Dual::Send.new(:reply, nb, [{ prefix: '10.9.0.0/24' }, { prefix: '10.9.1.0/24' }]))
    @a.send(:output, Dual::Send.new(:update, 'e0', [{ prefix: '10.9.0.0/24' }]))
    @a.send(:output, Dual::Stuck.new(nb, '10.9.0.0/24'))
    out = @a.events.since(mark)
    assert_equal ['query to all on e0: 10.9.0.0/24', 'reply to 10.0.12.2: 10.9.0.0/24, 10.9.1.0/24',
                  'stuck in active: 10.0.12.2 on 10.9.0.0/24, reset'], out.map(&:message)
    assert_equal [:dual] * 3, out.map(&:kind)
    assert_equal [nil, '10.0.12.2', '10.0.12.2'], out.map(&:peer)
    assert_equal :warn, out.last.level
  end

  def test_clear_neighbors
    start
    cleared, sends = @a.clear_neighbors('10.0.12.2')
    assert_equal ['10.0.12.2'], cleared
    carry(5, sends)
    assert_equal 'up', @a.neighbors.first[:state]
    assert_equal 'cleared', @a.events.since(0).find { _1.data[:state] == 'down' }.data[:reason]
    assert_equal [['10.0.12.2'], []].first, @a.clear_neighbors.first
    e = assert_raise(ArgumentError) { @a.clear_neighbors('10.9.9.9') }
    assert_match(/no neighbor 10.9.9.9/, e.message)
  end
end
