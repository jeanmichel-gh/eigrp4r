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
require 'eigrp/daemon/kernel'
require_relative '../../support/fake_netlink'
require_relative '../../support/core_pair'

# eigrp4rd's kernel: what DUAL installs goes in with protocol 192, and
# no other protocol's route is overwritten or deleted (eigrp.md, "The
# daemon"). On the fake kernel; test/interop/kernel_test.rb holds the
# same on Linux's.
class Kernel_Test < Test::Unit::TestCase
  include EIGRP::Daemon

  A = [['10.0.12.2', 'e0']].freeze
  B = [['10.0.13.2', 'e1']].freeze

  def setup
    @nl = FakeNetlink.new
    @k = Kernel.new(netlink: @nl, metric: 90)
  end

  def test_add_replace_delete_changes_first
    @k.sync('10.9.0.0/24' => A, '10.9.1.0/24' => A)
    assert_equal({ '10.9.0.0/24' => A, '10.9.1.0/24' => A }, @nl.ours)
    @nl.calls.clear
    @k.sync('10.9.0.0/24' => B, '10.9.2.0/24' => A)
    assert_equal [[:replace, '10.9.0.0/24'], [:add, '10.9.2.0/24'], [:delete, '10.9.1.0/24']], @nl.calls
    assert_equal({ '10.9.0.0/24' => B, '10.9.2.0/24' => A }, @nl.ours)
    @nl.calls.clear
    @k.sync('10.9.0.0/24' => B, '10.9.2.0/24' => A)
    assert_empty @nl.calls, 'nothing changed, nothing sent'
  end

  def test_a_route_of_another_protocol_at_our_metric_stays
    @nl.put('10.9.0.0/24', 90, 4) # static
    notes = @k.sync('10.9.0.0/24' => A)
    assert_equal [[:warn, '10.9.0.0/24 not in the kernel: another route to 10.9.0.0/24 with metric 90 is in the kernel',
                   { prefix: '10.9.0.0/24' }]], notes
    assert_equal [4, [['10.9.9.9', 'x']]], @nl.table[['10.9.0.0/24', 90]]
    assert_empty @k.sync('10.9.0.0/24' => A), 'the same refusal is noted once'
    @nl.table.delete(['10.9.0.0/24', 90])
    assert_equal [[:info, '10.9.0.0/24 in the kernel', { prefix: '10.9.0.0/24' }]], @k.sync('10.9.0.0/24' => A)
    assert_equal({ '10.9.0.0/24' => A }, @nl.ours)
  end

  def test_a_route_of_another_protocol_at_another_metric_is_beside_ours
    @nl.put('10.9.0.0/24', 120, 189) # rip
    @k.sync('10.9.0.0/24' => A)
    @k.sync({})
    assert_equal [189, [['10.9.9.9', 'x']]], @nl.table[['10.9.0.0/24', 120]], 'withdrawing ours left RIP\'s'
    assert_empty @nl.ours
  end

  def test_start_deletes_only_what_an_eigrp4rd_before_left
    @nl.put('10.9.0.0/24', 90, 192, A)
    @nl.put('10.9.1.0/24', 90, 4)
    assert_equal [[:info, '10.9.0.0/24 left by an eigrp4rd before: deleted', { prefix: '10.9.0.0/24' }]], @k.start
    assert_equal [['10.9.1.0/24', 90]], @nl.table.keys
  end

  def test_stop_deletes_ours_only
    @nl.put('10.9.5.0/24', 90, 4)
    @k.sync('10.9.0.0/24' => A)
    @k.stop
    assert_equal [['10.9.5.0/24', 90]], @nl.table.keys
  end

  def test_a_new_metric
    @k.sync('10.9.0.0/24' => A, '10.9.1.0/24' => A)
    @nl.put('10.9.1.0/24', 70, 4) # static, at the new metric
    notes = @k.remetric(70)
    assert_equal [[:warn, '10.9.1.0/24 not in the kernel: another route to 10.9.1.0/24 with metric 70 is in the kernel',
                   { prefix: '10.9.1.0/24' }]], notes
    assert_equal({ ['10.9.0.0/24', 70] => [192, A], ['10.9.1.0/24', 70] => [4, [['10.9.9.9', 'x']]] }, @nl.table,
                 'none left at 90; the static kept')
    assert_empty @k.remetric(70), 'the same metric: nothing'
    @nl.table.delete(['10.9.1.0/24', 70])
    @k.sync('10.9.0.0/24' => A, '10.9.1.0/24' => A)
    assert_equal({ '10.9.0.0/24' => A, '10.9.1.0/24' => A }, @nl.ours, 'tried again at the next sync')
    assert_equal [70], @nl.table.keys.map(&:last).uniq
  end

  def test_the_kernels_view
    @k.sync('10.9.0.0/24' => A)
    @nl.table[['10.9.0.0/24', 90]] = [192, B]
    assert_equal({ '10.9.0.0/24' => B }, @k.view)
  end

  # Two Cores with kernels: B's loopback goes into A's kernel, leaves it
  # when B says goodbye, and A's own refused route is tried again.
  def test_cores_keep_their_kernels
    a = FakeNetlink.new
    a.put('192.0.2.2/32', 90, 4)
    pair = CorePair.new(netlinks: { a: a, b: FakeNetlink.new })
    pair.start
    row = pair.a.routes.first
    assert_equal [false, 'another route to 192.0.2.2/32 with metric 90 is in the kernel', []],
                 row.values_at(:installed, :error, :kernel)
    a.table.delete(['192.0.2.2/32', 90])
    pair.carry(pair.a.config.hello_interval + 1) # tried again at the next timer
    assert_equal({ '192.0.2.2/32' => [['10.0.12.2', 'e0']] }, a.ours)
    assert_equal [true, nil, [{ via: '10.0.12.2', interface: 'e0' }]], pair.a.routes.first.values_at(:installed, :error, :kernel)
    pair.stop(pair.b)
    assert_empty a.ours, 'gone with B'
  end

  # A reset sends nothing at that moment; the route leaves the kernel
  # with it all the same, not at the next HELLO.
  def test_a_neighbor_gone_takes_its_routes_out_at_once
    a = FakeNetlink.new
    pair = CorePair.new(netlinks: { a: a })
    pair.start
    assert_equal 1, a.ours.size
    _, sends = pair.a.clear_neighbors
    assert_empty sends
    assert_empty a.ours
  end

  def test_stop_takes_our_routes_out
    a = FakeNetlink.new
    pair = CorePair.new(netlinks: { a: a })
    pair.start
    assert_equal 1, a.ours.size
    pair.stop(pair.a)
    assert_empty a.ours
  end

  def test_the_kernel_metric_is_the_files
    a = FakeNetlink.new
    pair = CorePair.new(netlinks: { a: a }, 'kernel_metric' => 70)
    pair.start
    assert_equal [['192.0.2.2/32', 70]], a.table.keys
  end
end
