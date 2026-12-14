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

# The property test of routescope docs/design/eigrp.md, "Tests": on
# random topologies, after a random change,
#
# - at every event of the change, the next hops installed (what each
#   router would put in the kernel) are loop free for every destination,
#   and none goes through a failed link once the router has lost the
#   neighbor on it;
# - once every destination is Passive again, every router has each
#   destination still reachable, through shortest paths only, at most
#   four, and none that is not. Not every equal-cost path: one that fails
#   the Feasibility Condition is rightly left out (3.2).
#
# Each topology has its own seed, EIGRP4R_SEED (1 by default) plus its
# number: a failure names the one to run again.
#
#   EIGRP4R_SEED=7 EIGRP4R_TOPOLOGIES=1000 ruby test/run_functional.rb -n /Property/
class Property_Test < Test::Unit::TestCase
  include EIGRP

  SEED = Integer(ENV.fetch('EIGRP4R_SEED', '1'))
  TOPOLOGIES = Integer(ENV.fetch('EIGRP4R_TOPOLOGIES', '300'))
  DELAYS = [10, 20, 50, 100, 200].freeze
  CHANGES = %i[cut carrier cost withdraw].freeze

  Link = Struct.new(:id, :a, :b, :delay, :failed)

  # n routers, 3 to 8, on a random spanning tree and some links more;
  # each with its own network on a passive interface.
  def topology(rng)
    n = rng.rand(3..8)
    links = (1...n).map { |i| [rng.rand(i), i] }
    (rng.rand(0..n)).times do
      a, b = rng.rand(n), rng.rand(n)
      links << [a, b].sort unless a == b || links.include?([a, b].sort) || links.include?([b, a])
    end
    links.each_with_index.map { |(a, b), i| Link.new(i + 1, a, b, DELAYS.sample(random: rng), false) }
           .then { [n, _1] }
  end

  def prefix(r) = "192.168.#{r}.0/24"
  def address(link, r) = "10.#{link.id}.0.#{r == link.a ? 1 : 2}"
  def ifname(link) = "l#{link.id}"

  def build(n, links)
    @wire = Wire.new
    @owner = {}
    n.times do |r|
      ports = { 'lo' => [:"lo#{r}", "192.168.#{r}.1", {}] }
      links.select { r == _1.a || r == _1.b }.each do |l|
        ports[ifname(l)] = [:"l#{l.id}", address(l, r), { delay: l.delay }]
        @owner[address(l, r)] = r
      end
      @wire.eigrp(r, ports, passive: ['lo'])
    end
    n.times { @wire[_1].start }
    n.times { @wire[_1].network(prefix(_1), 'lo') }
  end

  # Runs event by event for up to +seconds+, checking the next hops after
  # each, until every router is quiet.
  def settle(n, links, seconds, during:)
    limit = @wire.now + seconds
    while (due = @wire.scheduler.next_due) && due <= limit
      @wire.scheduler.run_until(due)
      check_next_hops(n, links) if during
      return true if quiet?(n, links) && @wire.now > @changed_at + 1
    end
    quiet?(n, links)
  end

  # Every destination Passive, nothing waiting to be acknowledged, and
  # no router still holding a neighbor over a failed link: a cut is
  # found at the hold time, 15 s.
  def quiet?(n, links)
    return false if links.any? { |l| l.failed && [l.a, l.b].any? { |r| @wire[r].neighbors.any? { _1.interface == ifname(l) } } }

    n.times.all? do |r|
      @wire[r].dual.prefixes.none? { @wire[r].dual.destination(_1).active? } &&
        @wire[r].neighbors.all? { _1.queue.empty? }
    end
  end

  def failed?(links, r, hop_address)
    links.any? { _1.failed && [address(_1, _1.a), address(_1, _1.b)].include?(hop_address) && (r == _1.a || r == _1.b) }
  end

  # At this event: no loop for any destination, and no next hop over a
  # failed link to a neighbor the router no longer has.
  def check_next_hops(n, links)
    n.times do |dest|
      p = prefix(dest)
      graph = n.times.to_h { |r| [r, (@wire[r].kernel[p] || []).map { |(hop, _)| @owner.fetch(hop) }] }
      n.times do |r|
        (@wire[r].kernel[p] || []).each do |(hop, ifname)|
          next unless failed?(links, r, hop)
          next if @wire[r].neighbors.any? { _1.address == hop && _1.interface == ifname }

          flunk("#{@case}: at #{@wire.now.round(3)} s, #{r} still sends #{p} to #{hop} over a failed link it knows")
        end
      end
      cycle = find_cycle(graph)
      flunk("#{@case}: at #{@wire.now.round(3)} s, a loop for #{p}: #{cycle.join(' -> ')}") if cycle
    end
  end

  def find_cycle(graph)
    state = {}
    walk = lambda do |r, path|
      return path + [r] if state[r] == :open
      return nil if state[r] == :done

      state[r] = :open
      graph[r].each { |h| (c = walk.(h, path + [r])) and return c }
      state[r] = :done
      nil
    end
    graph.each_key { |r| (c = walk.(r, [])) and return c }
    nil
  end

  # Shortest distances by delay, every link 100 Mb/s: the composite
  # metric orders paths as the sum of their delays.
  def distances(n, links, dest)
    dist = { dest => 0 }
    todo = [dest]
    until todo.empty?
      r = todo.min_by { dist[_1] }
      todo.delete(r)
      links.reject(&:failed).each do |l|
        next unless [l.a, l.b].include?(r)

        o = l.a == r ? l.b : l.a
        d = dist[r] + l.delay
        next unless dist[o].nil? || d < dist[o]

        dist[o] = d
        todo << o unless todo.include?(o)
      end
    end
    dist
  end

  # Converged: each router has each destination it can reach, through
  # neighbors on shortest paths only, and no route to one it cannot reach
  # or that is withdrawn. Not every equal-cost path: one whose RD is not
  # below the FD fails the FC, and the FD does not grow while Passive
  # (3.2), so DUAL rightly leaves it out.
  def check_converged(n, links)
    n.times do |dest|
      p = prefix(dest)
      dist = @withdrawn == dest ? {} : distances(n, links, dest)
      n.times do |r|
        next if r == dest

        got = (@wire[r].kernel[p] || []).map { @owner.fetch(_1[0]) }.sort
        unless dist[r]
          assert_equal [], got, "#{@case}: #{r} has #{p}, unreachable"
          next
        end
        want = links.reject(&:failed).filter_map do |l|
          next unless [l.a, l.b].include?(r)

          o = l.a == r ? l.b : l.a
          o if dist[o] && dist[o] + l.delay == dist[r]
        end
        assert_not_empty got, "#{@case}: #{r} has no route to #{p}"
        assert_operator got.size, :<=, 4, "#{@case}: #{r}'s next hops for #{p}, at most four"
        assert_empty got - want, "#{@case}: #{r}'s next hops for #{p}, on shortest paths #{want}"
      end
    end
  end

  def change(rng, n, links)
    kind = CHANGES.sample(random: rng)
    link = links.sample(random: rng)
    case kind
    when :cut, :carrier
      link.failed = true
      @wire.cut(:"l#{link.id}")
      if kind == :carrier
        [[link.a, link.b], [link.b, link.a]].each do |r, o|
          nb = @wire[r].neighbors.find { _1.address == address(link, o) }
          @wire[r].transport.reset(nb, :carrier) if nb
        end
      end
      [kind, "link #{link.id} (#{link.a}-#{link.b})"]
    when :cost
      link.delay = (DELAYS - [link.delay]).sample(random: rng)
      [link.a, link.b].each { @wire[_1].dual.link(ifname(link), Metric.link(delay: link.delay)) }
      [kind, "link #{link.id} (#{link.a}-#{link.b}) to #{link.delay}"]
    when :withdraw
      r = rng.rand(n)
      @withdrawn = r
      @wire[r].network(prefix(r), nil)
      [kind, "router #{r}'s network"]
    end
  end

  def test_random_topologies
    TOPOLOGIES.times do |i|
      rng = Random.new(SEED + i)
      n, links = topology(rng)
      @withdrawn = nil
      @case = "seed #{SEED + i}, #{n} routers, links #{links.map { "#{_1.a}-#{_1.b}:#{_1.delay}" }.join(' ')}"
      build(n, links)
      @changed_at = 0
      assert settle(n, links, 60, during: false), "#{@case}: no convergence at the start"
      check_converged(n, links)
      kind, what = change(rng, n, links)
      @case += ", #{kind} #{what}"
      @changed_at = @wire.now
      assert settle(n, links, 60, during: true), "#{@case}: no convergence after the change"
      check_converged(n, links)
    end
  end
end
