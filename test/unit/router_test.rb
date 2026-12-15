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

# EIGRP::Router: Transport and Dual together, on test/support/wire.rb,
# as octets. RFC 7868 3.6's worked example, and what step 2 left to
# DUAL.
class Router_Test < Test::Unit::TestCase
  include EIGRP

  N = '192.168.9.0/24'

  # Each link a segment; the router's address on it is 10.0.LINK.ID.
  LINKS = { ab: 1, ad: 2, bc: 3, dc: 4 }.freeze
  IDS = { a: 1, b: 2, c: 3, d: 4 }.freeze

  def build(*links, routers: IDS.keys, **options)
    @wire = Wire.new
    routers.each do |r|
      ports = links.select { _1.to_s.include?(r.to_s) }.to_h do |l|
        ["#{l}", [l, "10.0.#{LINKS.fetch(l)}.#{IDS.fetch(r)}", {}]]
      end
      ports['n'] = [:n, '192.168.9.1', {}] if r == :a
      @wire.eigrp(r, ports, **options)
    end
    routers.each { @wire[_1].start }
    @wire[:a].network(N, 'n')
    @wire.run(20)
  end

  def addr(router, link) = "10.0.#{LINKS.fetch(link)}.#{IDS.fetch(router)}"

  # Distances in Figure 2's units: every link 100 Mbps and 10, so one
  # hop more is 2560 more, and A's own network is 28160.
  def cost(hops) = 25_600 + (2560 * hops)

  def route(r) = @wire[r].dual.destination(N)

  def transitions(r, from)
    @wire.events(r, Dual::Transition).drop(from).map(&:number)
  end

  def queries(r, from)
    @wire.events(r, Dual::Send).drop(from).count { _1.opcode == :query }
  end

  def marks = IDS.keys.to_h { [_1, [@wire.events(_1, Dual::Transition).size, @wire.events(_1, Dual::Send).size]] }

  # Figure 2: A has N; B and D through A; C through B and D, at equal
  # cost, both its successors.
  def test_figure_2_the_stable_topology
    build(:ab, :ad, :bc, :dc)
    assert_equal({ a: cost(1), b: cost(2), c: cost(3), d: cost(2) }, IDS.keys.to_h { [_1, route(_1).fd] })
    assert_equal [[addr(:a, :ab), 'ab']], @wire[:b].kernel[N]
    assert_equal [[addr(:a, :ad), 'ad']], @wire[:d].kernel[N]
    assert_equal [[addr(:b, :bc), 'bc'], [addr(:d, :dc), 'dc']], @wire[:c].kernel[N]
  end

  # Figure 3: the link A-D fails. D goes Active and queries C; C has a
  # feasible successor, B, stays Passive and replies with 3; D takes C
  # at 4. A and B are not involved.
  def test_figure_3_link_a_d_fails
    build(:ab, :ad, :bc, :dc)
    mark = marks
    @wire.cut(:ad)
    @wire.run(20)

    assert_equal [4, 8, 15], transitions(:d, mark[:d][0]).first(3)
    assert_equal [2], transitions(:d, mark[:d][0]).drop(3).uniq,
                 'then C, no longer poisoning toward D, sends its UPDATE'
    assert_equal [2], transitions(:c, mark[:c][0]).uniq
    assert_equal [[addr(:b, :bc), 'bc']], @wire[:c].kernel[N]
    assert_equal cost(4), route(:d).fd
    assert_equal [[addr(:c, :dc), 'dc']], @wire[:d].kernel[N]
    %i[a b].each { assert_equal 0, queries(_1, mark[_1][1]), "#{_1} sends no QUERY" }
    assert_equal [], transitions(:b, mark[:b][0])
  end

  # Figure 4, without the link D-C: the link A-B fails. B has no
  # feasible successor and queries C; C, its only other neighbor gone,
  # goes Active, has nobody to ask, replies unreachable and drops N; B
  # drops N on that REPLY. A and D are not involved.
  def test_figure_4_link_a_b_fails_with_no_feasible_successor
    build(:ab, :ad, :bc)
    mark = marks
    @wire.cut(:ab)
    @wire.run(20)

    assert_equal [4, 8, 15], transitions(:b, mark[:b][0])
    assert_equal [3, 13], transitions(:c, mark[:c][0])
    assert_nil route(:b)
    assert_nil route(:c)
    assert_nil @wire[:b].kernel[N]
    assert_nil @wire[:c].kernel[N]
    assert_equal 0, queries(:d, mark[:d][1])
    assert_equal [[addr(:a, :ad), 'ad']], @wire[:d].kernel[N]
  end

  # Step 2's promise: the routes of the UPDATE that completes the INIT
  # exchange are in DUAL and the kernel the moment the neighbor is up.
  def test_routes_are_installed_when_the_neighbor_comes_up
    build(:ab, routers: %i[a b])
    up = @wire.events(:b).index { _1.is_a?(Transport::NeighborUp) }
    installed = @wire.events(:b).index { _1.is_a?(Dual::Install) && _1.prefix == N }
    assert up && installed
    assert_operator installed, :>, up
    assert_equal [[addr(:a, :ab), 'ab']], @wire[:b].kernel[N]
  end

  # 4.4.1: a neighbor that acknowledges a QUERY and never replies (here
  # a Transport with no DUAL) gets an SIA-QUERY at 90 s, is stuck at
  # 180 s and reset; the route then goes Passive without it.
  def test_a_neighbor_that_never_replies_is_reset
    @wire = Wire.new
    @wire.eigrp(:a, { 'ab' => [:ab, addr(:a, :ab), {}], 'n' => [:n, '192.168.9.1', {}] })
    @wire.eigrp(:b, { 'ab' => [:ab, addr(:b, :ab), {}], 'bs' => [:bs, '10.0.5.2', {}] })
    @wire.router(:s, { 'bs' => [:bs, '10.0.5.9'] })
    %i[a b s].each { @wire[_1].start }
    @wire[:a].network(N, 'n')
    @wire.run(20)
    assert_equal 1, @wire[:b].neighbors.count { _1.state == :up && _1.address == '10.0.5.9' }

    @wire.cut(:ab)
    200.times { @wire.run(0.1) unless route(:b).active? }
    assert route(:b).active?
    t = @wire.now
    @wire.run(89.9)
    assert_empty @wire.events(:b, Dual::Send).select { _1.opcode == :sia_query }
    @wire.run(0.2)
    assert_equal 1, @wire.events(:b, Dual::Send).count { _1.opcode == :sia_query }
    assert @wire.hops.any? { _1.from == :s && _1.packet.ack.positive? }, 'the SIA-QUERY is acknowledged'
    @wire.run(89.8)
    assert_empty @wire.events(:b, Dual::Stuck), 'the acknowledgment extends nothing'
    @wire.run(0.2)
    assert_equal [Dual::Stuck], @wire.events(:b, Dual::Stuck).map(&:class)
    assert @wire.events(:b, Transport::NeighborDown).any? { _1.reason == :stuck_in_active }
    assert_nil route(:b), 'Passive without it, and N gone'
    assert_nil @wire[:b].kernel[N]
    assert_in_delta 180, @wire.now - t, 0.2
  end
end
