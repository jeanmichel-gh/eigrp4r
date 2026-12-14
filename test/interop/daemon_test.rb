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
require 'open3'
require 'rbconfig'
require_relative 'pair'

# Two eigrp4rd, each in a network namespace of its own: the adjacency,
# the routes, clear.neighbors, the goodbye on TERM, and one eigrp4rd per
# namespace. Root, as the interop tier; EIGRP4R_REQUIRE_FRR makes a run
# that cannot fail.
class Daemon_Interop_Test < Test::Unit::TestCase
  ADDR = Pair::ADDR
  LOOP = Pair::LOOP

  def setup
    if (why = Pair.missing)
      flunk "EIGRP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['EIGRP4R_REQUIRE_FRR']
      omit(why)
    end
    @pair = Pair.new('dm')
  end

  def teardown = @pair&.close

  def test_two_eigrp4rd
    p = @pair
    %i[a b].each { p.start(_1) }
    up = p.wait_for(20) { p.cli(:a, 'show.neighbors')&.find { _1['state'] == 'up' } }
    assert up, "no neighbor: #{p.log(:a)}"
    assert_equal({ 'address' => ADDR[:b], 'interface' => 'e0' }, up.slice('address', 'interface'))
    route = p.wait_for(10) { p.cli(:a, 'show.routes')&.find { _1['prefix'] == LOOP[:b] } }
    assert_equal [{ 'via' => ADDR[:b], 'interface' => 'e0' }], route&.fetch('next_hops'), p.log(:a)
    t = p.cli(:b, 'show.topology', "prefix=#{LOOP[:a]}").first
    assert_equal [30_720, [ADDR[:a]]], [t['fd'], t['successors']]

    second, status = Open3.capture2e('ip', 'netns', 'exec', p.ns[:a], RbConfig.ruby, File.join(Pair::EXE, 'eigrp4rd'),
                                     '-f', p.file(:a))
    assert_equal 1, status.exitstatus
    assert_match(/has an eigrp4rd already/, second)

    assert_equal({ 'cleared' => [ADDR[:b]] }, p.cli(:a, 'clear.neighbors', "address=#{ADDR[:b]}"))
    assert p.wait_for(20) { p.cli(:a, 'show.neighbors')&.any? { _1['state'] == 'up' } }, 'it came back'

    p.stop(:a)
    gone = p.wait_for(5) { p.cli(:b, 'show.neighbors')&.empty? && p.cli(:b, 'show.routes')&.empty? }
    assert gone, "B still has A: #{p.cli(:b, 'show.neighbors')}"
    assert_match(/#{ADDR[:a]} on e0 down: goodbye/, p.log(:b))
  end
end
