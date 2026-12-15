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

# EIGRP::Dual alone, RFC 7868 3: the topology table, the Feasibility
# Condition, each of 3.5's sixteen transitions, and the active time of
# 4.4.1. Neighbors are plain structs; packets are their routes. Every
# link is Metric.link (100 Mbps, 100 us), so a route a neighbor reports
# with delay +d+ has RD 25600 + d and CD 25600 + d + 2560.
class Dual_Test < Test::Unit::TestCase
  include EIGRP

  Nb = Struct.new(:address, :interface)
  X = Nb.new('10.0.0.2', 'e0')
  Y = Nb.new('10.0.1.2', 'e1')
  Z = Nb.new('10.0.2.2', 'e2')
  N = '10.9.0.0/16'

  def setup
    @scheduler = Runtime::Scheduler.new(Runtime::ManualClock.new)
    @out = []
    @dual = dual
    [X, Y, Z].each { up(_1) }
  end

  def dual(**options)
    Dual.new(scheduler: @scheduler, output: ->(e) { @out << e },
             links: %w[e0 e1 e2].to_h { [_1, Metric.link] }, **options)
  end

  def up(nb, dual = @dual)
    dual.neighbor_new(nb)
    dual.neighbor_up(nb)
  end

  def route(delay, prefix: N, **more)
    { type: :ipv4_internal, next_hop: '0.0.0.0', delay: delay, bandwidth: 25_600, prefix: prefix, **more }
  end

  def unreachable(prefix: N)
    route(Metric::UNREACHABLE, prefix: prefix)
  end

  def rd(delay) = 25_600 + delay
  def cd(delay) = 25_600 + delay + 2560

  def got(opcode, nb, *routes)
    @dual.receive(opcode, nb, routes)
  end

  # Clears what was emitted, runs the block, and answers what it emitted.
  def watch
    @out.clear
    yield
    @out.dup
  end

  def transitions(events = @out)
    events.grep(Dual::Transition).map(&:number)
  end

  def sends(events = @out, opcode = nil)
    s = events.grep(Dual::Send)
    opcode ? s.select { _1.opcode == opcode } : s
  end

  def sent_to(events, opcode, to)
    sends(events, opcode).select { _1.to == to }.flat_map(&:routes)
  end

  def d = @dual.destination(N)

  # X the successor at delay 1000 (FD cd(1000)), and Y a feasible
  # successor: RD rd(2000) < FD.
  def with_feasible_successor
    got(:update, X, route(1000))
    got(:update, Y, route(2000))
    assert_equal [X], d.successors
    assert_equal cd(1000), d.fd
  end

  # X the successor; Y's RD rd(5000) is not below FD cd(1000).
  def without_feasible_successor
    got(:update, X, route(1000))
    got(:update, Y, route(5000))
    assert_equal [X], d.successors
  end

  # (4): X's metric grows and no feasible successor: Active, oij 1.
  def go_active_ourselves
    without_feasible_successor
    got(:update, X, route(6000))
    assert d.active?
    assert_equal 1, d.oij
  end

  # (3): X, the successor, queries: Active, oij 3.
  def go_active_on_its_query
    without_feasible_successor
    got(:query, X, route(6000))
    assert d.active?
    assert_equal 3, d.oij
  end

  # ---- the table and the FC ----

  def test_the_least_cd_is_the_successor_and_the_fd
    got(:update, Y, route(2000))
    got(:update, X, route(1000))
    assert_equal [X], d.successors
    assert_equal cd(1000), d.fd
    assert_equal({ X => rd(1000), Y => rd(2000) }, d.paths.transform_values(&:rd))
    assert_equal [[X.address, 'e0']], d.installed
  end

  # 3.3: the RD must be below the FD; equal is not enough.
  def test_an_rd_equal_to_the_fd_is_not_feasible
    got(:update, X, route(1000))
    got(:update, Y, route(1000 + 2560))
    assert_equal cd(1000), d.paths[Y].rd
    events = watch { got(:update, X, unreachable) }
    assert_equal [4], transitions(events)
    assert d.active?
  end

  def test_equal_cost_successors_up_to_max_paths
    got(:update, X, route(1000))
    got(:update, Y, route(1000))
    assert_equal [X, Y], d.successors
    assert_equal [[X.address, 'e0'], [Y.address, 'e1']], d.installed

    one = dual(max_paths: 1)
    [X, Y].each { up(_1, one) }
    one.receive(:update, Y, [route(1000)])
    one.receive(:update, X, [route(1000)])
    assert_equal [X], one.destination(N).successors
  end

  # 5.4.1: internal before external, whatever the metric: "if an
  # internal route is received, the diffusing computation will be run
  # considering only the internal routes".
  def test_internal_routes_are_preferred
    external = { type: :ipv4_external, next_hop: '0.0.0.0', origin_router: '1.1.1.1', external_as: 1,
                 external_protocol: 2, delay: 10, bandwidth: 25_600, prefix: N }
    got(:update, X, external)
    assert_equal [X], d.successors
    events = watch { got(:update, Y, route(9000)) }
    assert_equal [4], transitions(events), 'rd(9000) fails the FC of the external route'
    got(:reply, X, external)
    got(:reply, Z, unreachable)
    events = watch { got(:reply, Y, route(9000)) }
    assert_equal [8, 15], transitions(events)
    assert_equal [Y], d.successors
    assert_equal :ipv4_internal, sends(events, :update).first.routes.first[:type]

    setup
    got(:update, Y, route(9000))
    events = watch { got(:update, X, external) }
    assert_equal [Y], d.successors, 'an external route never displaces an internal one'
    assert_empty sends(events, :query)
  end

  # 5.3.6 and step 2: a pending neighbor's routes are kept, not used,
  # and taken the moment it is up.
  def test_a_pending_neighbors_routes_wait_until_it_is_up
    w = Nb.new('10.0.0.9', 'e0')
    @dual.neighbor_new(w)
    events = watch do
      @dual.receive(:update, w, [route(1000)])
      @dual.receive(:query, w, [route(1000)])
    end
    assert_equal({ w => rd(1000) }, d.paths.transform_values(&:rd))
    assert_empty d.successors
    assert_empty events, 'no transition, no REPLY, nothing installed'

    events = watch { @dual.neighbor_up(w) }
    assert_equal [w], d.successors
    assert_equal [Dual::Install.new(N, [[w.address, 'e0']])], events.grep(Dual::Install)
  end

  # 4.1: a new neighbor is sent the whole table by unicast; 5.4.2: on
  # the successor's interface the route is poisoned.
  def test_a_new_neighbor_gets_the_table
    got(:update, X, route(1000))
    w = Nb.new('10.0.1.9', 'e1')
    v = Nb.new('10.0.0.9', 'e0')
    events = watch { [w, v].each { up(_1) } }
    assert_equal [cd(1000) - 25_600], sent_to(events, :update, w).map { _1[:delay] }
    assert_empty sent_to(events, :update, v), 'nothing but unreachable on the successor interface'
  end

  # 5.4.2: poison reverse on the successor's interface, the new distance
  # on the others.
  def test_updates_poison_the_successor_interface
    events = watch { got(:update, X, route(1000)) }
    assert_equal %w[e1 e2], sends(events, :update).map(&:to).sort
    assert_equal [1000 + 2560], sends(events, :update).flat_map(&:routes).map { _1[:delay] }.uniq
    events = watch { got(:update, Y, route(0)) }
    assert_equal [Y], d.successors
    assert_equal({ 'e0' => [2560], 'e1' => [Metric::UNREACHABLE], 'e2' => [2560] },
                 sends(events, :update).to_h { [_1.to, _1.routes.map { |r| r[:delay] }] })
  end

  # 4.3: a QUERY for a destination we have no route to gets an
  # unreachable REPLY; a REPLY for one not Active is dropped.
  def test_query_for_an_unknown_destination_and_stray_reply
    events = watch { got(:query, X, route(1000, prefix: '10.7.0.0/16')) }
    assert_equal [X], @dual.destination('10.7.0.0/16').successors
    assert_equal [Metric::UNREACHABLE], sent_to(events, :reply, X).map { _1[:delay] }, 'poisoned to X'

    events = watch { got(:query, Y, unreachable(prefix: '10.6.0.0/16')) }
    assert_equal [Metric::UNREACHABLE], sent_to(events, :reply, Y).map { _1[:delay] }
    assert_nil @dual.destination('10.6.0.0/16')

    with_feasible_successor
    events = watch { got(:reply, Z, route(0)) }
    assert_empty events
    refute d.paths.key?(Z)
  end

  # A neighbor gone takes its routes; a feasible successor takes over in
  # the kernel at once.
  def test_neighbor_down_moves_to_the_feasible_successor
    with_feasible_successor
    events = watch { @dual.neighbor_down(X) }
    assert_equal [2], transitions(events)
    assert_equal [Dual::Install.new(N, [[Y.address, 'e1']])], events.grep(Dual::Install)
  end

  # ---- the sixteen transitions, each alone ----

  def test_1_query_from_another_with_a_feasible_successor
    with_feasible_successor
    events = watch { got(:query, Z, route(3000)) }
    assert_equal [1], transitions(events)
    refute d.active?
    assert_equal rd(3000), d.paths[Z].rd, 'recorded'
    assert_equal [1000 + 2560], sent_to(events, :reply, Z).map { _1[:delay] }

    events = watch { got(:query, Z, route(500)) }
    assert_equal [1], transitions(events)
    assert_equal [Z], d.successors, 'the FC run again: Z is the least now'
    assert_equal [Metric::UNREACHABLE], sent_to(events, :reply, Z).map { _1[:delay] },
                 'poison reverse: Z is the successor'
  end

  def test_2_a_change_with_a_feasible_successor_left
    with_feasible_successor
    events = watch { got(:update, X, unreachable) }
    assert_equal [2], transitions(events)
    assert_equal [Y], d.successors
    assert_equal cd(1000), d.fd, 'the FD does not grow while Passive'
    assert_empty sends(events, :query)
  end

  def test_3_query_from_the_successor_without_a_feasible_successor
    without_feasible_successor
    events = watch { got(:query, X, route(6000)) }
    assert_equal [3], transitions(events)
    assert d.active?
    assert_equal 3, d.oij
    assert_equal %w[e1 e2], sends(events, :query).map(&:to).sort, 'split horizon: not to X'
    assert_equal Set[Y, Z], d.pending
    assert_empty sends(events, :reply), 'X has its REPLY once Passive'
    assert_equal [Dual::Install.new(N, [])], events.grep(Dual::Install), 'an Active route is unusable'
  end

  # 5.4.2.3: on an interface shared with the querying successor, the
  # others are asked by unicast, so the successor is not.
  def test_3_split_horizon_on_a_shared_interface
    w = Nb.new('10.0.1.9', 'e1')
    up(w)
    got(:update, w, route(1000))
    got(:update, X, route(5000))
    events = watch { got(:query, w, route(6000)) }
    assert_equal [3], transitions(events)
    assert_equal [Y, 'e0', 'e2'], sends(events, :query).map(&:to).sort_by(&:to_s)
    assert_equal Set[X, Y, Z], d.pending
  end

  def test_4_a_change_without_a_feasible_successor
    without_feasible_successor
    events = watch { got(:update, X, route(6000)) }
    assert_equal [4], transitions(events)
    assert_equal 1, d.oij
    assert_equal({ 'e0' => Metric::UNREACHABLE, 'e1' => 6000 + 2560, 'e2' => 6000 + 2560 },
                 sends(events, :query).to_h { [_1.to, _1.routes.first[:delay]] },
                 'the distance through the successor; poisoned toward it (5.4.2)')
    assert_equal [X], d.successors, 'the successor and FD stay for the computation (3.2)'
    assert_equal cd(1000), d.fd
  end

  # (4), and 3.3: the successor's own link grows, so its RD still meets
  # the FC but Y, which does not, now gives the least cost. Passive needs
  # the least-cost path to meet the FC (3.2), so the route goes Active.
  def test_4_the_successors_link_grows_past_a_path_that_fails_the_fc
    without_feasible_successor
    assert_operator rd(1000), :<, d.fd, 'X still meets the FC'
    events = watch { @dual.link('e0', Metric.link(delay: 1000)) }
    assert_operator d.paths[Y].cd, :<, d.paths[X].cd, 'Y now gives the least cost'
    assert_equal [4], transitions(events)
    assert d.active?
    assert_equal 1, d.oij
    assert_equal %w[e0 e1 e2], sends(events, :query).map(&:to).sort
    assert_equal [Dual::Install.new(N, [])], events.grep(Dual::Install)
  end

  # (2): the same growth, with a feasible successor at the least cost:
  # Passive, and on it.
  def test_2_the_successors_link_grows_and_a_feasible_successor_is_cheaper
    with_feasible_successor
    events = watch { @dual.link('e0', Metric.link(delay: 1000)) }
    assert_equal [2], transitions(events)
    assert_equal [Y], d.successors
    assert_empty sends(events, :query)
  end

  # eigrp4r-sim's routes: a connected network advertised with a vector
  # given, kept when its link's cost changes.
  def test_a_connected_network_with_a_metric_given
    far = Metric.link(delay: 500)
    events = watch { @dual.connect(N, 'e0', metric: far) }
    assert_equal [far.to_tlv.slice(:delay)], sends(events, :update).flat_map(&:routes).map { _1.slice(:delay) }.uniq
    events = watch { @dual.link('e0', Metric.link(delay: 20)) }
    assert_empty sends(events, :update), 'the vector stays the one given'
    assert_equal far, d.paths[:connected].computed
    @dual.connect(N, 'e0')
    assert_equal Metric.link(delay: 20).delay, d.paths[:connected].computed.delay, 'without one, the link again'
  end

  def test_5_query_from_the_successor_while_active
    go_active_ourselves
    events = watch { got(:query, X, route(7000)) }
    assert_equal [5], transitions(events)
    assert_equal 2, d.oij
    assert_empty sends(events)
  end

  def test_6_query_from_another_while_active
    go_active_ourselves
    events = watch { got(:query, Y, route(3000)) }
    assert_equal [6], transitions(events)
    assert_equal [6000 + 2560], sent_to(events, :reply, Y).map { _1[:delay] }
    assert_equal rd(3000), d.paths[Y].rd, 'recorded'
  end

  # (6) after (5): X, the successor, has queried with the route
  # unreachable, so the distance through it is infinite now. The REPLY to
  # Y says so, not the distance the route went Active with.
  def test_6_the_reply_carries_the_distance_through_the_successor_now
    go_active_ourselves
    got(:query, X, unreachable)
    events = watch { got(:query, Y, route(3000)) }
    assert_equal [6], transitions(events)
    assert_equal [Metric::UNREACHABLE], sent_to(events, :reply, Y).map { _1[:delay] }
    assert_equal [X], d.successors, 'the successor stays (3.2)'
    assert_equal cd(1000), d.fd, 'and the FD'
  end

  def test_7_a_change_while_active
    go_active_ourselves
    events = watch { got(:update, Y, route(4000)) }
    assert_equal [7], transitions(events)
    assert_empty sends(events), 'neither QUERY nor UPDATE while Active'
    assert_equal rd(4000), d.paths[Y].rd
  end

  def test_8_a_reply
    go_active_ourselves
    events = watch { got(:reply, Y, unreachable) }
    assert_equal [8], transitions(events)
    assert_equal Set[X, Z], d.pending
    events = watch { @dual.neighbor_down(Z) }
    assert_equal [8], transitions(events), 'a neighbor gone has replied'
    assert_equal Set[X], d.pending
  end

  def test_9_the_successor_link_grows_after_our_query
    go_active_ourselves
    events = watch { @dual.link('e0', Metric.link(delay: 50)) }
    assert_equal [9], transitions(events)
    assert_equal 0, d.oij
    refute d.pending.include?(X), 'as a REPLY from the successor'
  end

  def test_10_the_successor_link_grows_after_its_query
    go_active_on_its_query
    events = watch { @dual.link('e0', Metric.link(delay: 50)) }
    assert_equal [10], transitions(events)
    assert_equal 2, d.oij
  end

  def test_11_all_replied_after_a_change_and_no_feasible_successor
    go_active_ourselves
    @dual.link('e0', Metric.link(delay: 50))
    got(:reply, Y, unreachable)
    events = watch { got(:reply, Z, unreachable) }
    assert_equal [8, 11], transitions(events)
    assert d.active?
    assert_equal 1, d.oij
    assert_equal %w[e0 e1 e2], sends(events, :query).map(&:to).sort
  end

  def test_12_all_replied_after_its_query_and_no_feasible_successor
    go_active_on_its_query
    @dual.link('e0', Metric.link(delay: 50))
    got(:reply, Y, unreachable)
    events = watch { got(:reply, Z, unreachable) }
    assert_equal [8, 12], transitions(events)
    assert_equal 3, d.oij
    assert_equal %w[e1 e2], sends(events, :query).map(&:to).sort, 'still not to X'
    assert_equal [6000 + (50 * 256)], sends(events, :query).flat_map(&:routes).map { _1[:delay] }.uniq,
                 'the distance through X now, its link grown'
  end

  def test_13_all_replied_to_the_successors_query
    go_active_on_its_query
    got(:reply, Y, unreachable)
    events = watch { got(:reply, Z, route(3000)) }
    assert_equal [8, 13], transitions(events)
    refute d.active?
    assert_equal [Z], d.successors
    assert_equal cd(3000), d.fd, 'the FD reset'
    assert_equal [3000 + 2560], sent_to(events, :reply, X).map { _1[:delay] }
    assert_equal [Dual::Install.new(N, [[Z.address, 'e2']])], events.grep(Dual::Install)
  end

  def test_14_all_replied_after_a_change_and_the_fc_met
    go_active_ourselves
    @dual.link('e0', Metric.link(delay: 50))
    got(:reply, Z, unreachable)
    events = watch { got(:reply, Y, route(0)) }
    assert_equal [8, 14], transitions(events)
    refute d.active?
    assert_equal [Y], d.successors
    assert_equal cd(0), d.fd, 'the least distance since going Active'
    assert_empty sends(events, :reply)
  end

  def test_15_all_replied_to_our_query
    go_active_ourselves
    got(:reply, X, route(6000))
    got(:reply, Y, unreachable)
    events = watch { got(:reply, Z, unreachable) }
    assert_equal [8, 15], transitions(events)
    assert_equal [X], d.successors
    assert_equal cd(6000), d.fd, 'reset to infinity, then the least reported'
    assert_empty sends(events, :reply)
  end

  def test_16_all_replied_after_its_query_and_a_feasible_successor
    go_active_ourselves
    got(:query, X, route(7000))
    got(:reply, X, route(7000))
    got(:reply, Z, unreachable)
    events = watch { got(:reply, Y, route(0)) }
    assert_equal [8, 16], transitions(events)
    assert_equal [Y], d.successors
    assert_equal [2560], sent_to(events, :reply, X).map { _1[:delay] }, 'the REPLY X is owed'
  end

  # All neighbors gone while Active: X's loss is (9), the last flag
  # cleared is (8), (11)'s new QUERY goes to nobody, so (15) follows, and
  # the destination is dropped.
  def test_the_route_is_gone_when_nobody_has_it
    go_active_ourselves
    events = watch { [X, Y].each { @dual.neighbor_down(_1) } }
    assert_equal [9, 8], transitions(events)
    events = watch { @dual.neighbor_down(Z) }
    assert_equal [8, 11, 15], transitions(events)
    assert_nil @dual.destination(N)
  end

  # ---- 4.4.1: the active time ----

  def test_no_reply_is_stuck_at_the_active_time
    go_active_ourselves
    got(:reply, X, route(6000))
    got(:reply, Y, unreachable)
    events = watch { @scheduler.advance(89.9) }
    assert_empty sends(events)
    events = watch { @scheduler.advance(0.1) }
    assert_equal [Z], sends(events, :sia_query).map(&:to)
    events = watch { @scheduler.advance(90) }
    assert_equal [Dual::Stuck.new(Z, N)], events.grep(Dual::Stuck)
  end

  # 4.4.1.1: each SIA-REPLY with ACTIVE gives another half-interval, up
  # to three SIA-QUERYs; then stuck.
  def test_three_sia_replies_then_stuck
    go_active_ourselves
    got(:reply, X, route(6000))
    got(:reply, Y, unreachable)
    queries = []
    stuck_at = nil
    @out.clear
    40.times do
      @scheduler.advance(10)
      new = sends(@out, :sia_query)
      queries += new
      new.each { got(:sia_reply, Z, route(9000, flags: [:active])) }
      stuck_at ||= @scheduler.now if @out.grep(Dual::Stuck).any?
      @out.clear
    end
    assert_equal 3, queries.size
    assert_equal 360, stuck_at.round
  end

  # A router that stops leaves no active timer to fire into a DUAL no
  # longer listened to.
  def test_stop_cancels_the_active_timers
    go_active_ourselves
    @out.clear
    @dual.stop
    @scheduler.advance(400)
    assert_empty @out
  end

  # A new active time is taken at the next destination to go Active.
  def test_a_new_active_time
    @dual.sia_time = 40
    go_active_ourselves
    @out.clear
    @scheduler.advance(19)
    assert_empty sends(@out, :sia_query)
    @scheduler.advance(1)
    assert_equal 3, sends(@out, :sia_query).size, 'to each owing a REPLY, at half of 40 s, not of 180'
  end

  # Only a REPLY clears the flag; an SIA-REPLY without ACTIVE extends
  # nothing.
  def test_an_sia_reply_without_active_extends_nothing
    go_active_ourselves
    got(:reply, X, route(6000))
    got(:reply, Y, unreachable)
    @scheduler.advance(90)
    events = watch do
      got(:sia_reply, Z, route(9000))
      @scheduler.advance(90)
    end
    assert_equal [Dual::Stuck.new(Z, N)], events.grep(Dual::Stuck)
    assert d.pending.include?(Z)
  end

  def test_a_reply_ends_the_active_time
    go_active_ourselves
    got(:reply, X, route(6000))
    got(:reply, Y, unreachable)
    @scheduler.advance(90)
    got(:reply, Z, unreachable)
    refute d.active?
    events = watch { @scheduler.advance(600) }
    assert_empty events
  end

  # 4.4.1.1: an SIA-QUERY while Active is answered with SIA-REPLY ACTIVE.
  def test_sia_query_while_active
    go_active_ourselves
    events = watch { got(:sia_query, Y, route(3000)) }
    r = sent_to(events, :sia_reply, Y)
    assert_equal [[:active]], r.map { _1[:flags] }
  end

  # 4.4.1.1: an SIA-QUERY not seen as a QUERY is one: a REPLY when a
  # successor exists; from the successor with the FC failing, Active and
  # an SIA-REPLY ACTIVE.
  def test_sia_query_as_a_query
    with_feasible_successor
    events = watch { got(:sia_query, Z, route(9000)) }
    assert_equal 1, sent_to(events, :reply, Z).size
    assert_empty sends(events, :sia_reply)

    setup
    without_feasible_successor
    events = watch { got(:sia_query, X, route(9000)) }
    assert d.active?
    assert_equal [[:active]], sent_to(events, :sia_reply, X).map { _1[:flags] }
    assert_empty sent_to(events, :reply, X)
  end
end
