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
require_relative 'pair'

# eigrp4rd's routes in Linux's kernel, protocol 192, and no other
# protocol's touched (routescope docs/design/eigrp.md, "The daemon"):
# with a static route and a RIP route to prefixes eigrp4rd learns,
#
#  1. it replaces or deletes a route only if it carries protocol 192:
#     a static route to the prefix at its metric stays, and its own is
#     refused, said in show.routes and the log;
#  2. it never overwrites another protocol's route: a RIP route at 120
#     stays beside its own at 90, and stays when its own goes;
#  3. at start it deletes only protocol 192's leftovers.
#
# The refusal of another daemon's protocol number is in
# test/unit/daemon/netlink_test.rb. Root; EIGRP4R_REQUIRE_FRR makes a
# run that cannot fail.
class Kernel_Interop_Test < Test::Unit::TestCase
  ADDR = Pair::ADDR
  LOOP = Pair::LOOP
  STATIC = '10.9.2.0/24'
  LEFTOVER = '10.9.7.0/24'
  RIP_VIA = '10.0.12.9' # its own gateway, so `ip route get` tells the two apart

  def setup
    if (why = Pair.missing)
      flunk "EIGRP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['EIGRP4R_REQUIRE_FRR']
      omit(why)
    end
    @pair = Pair.new('km')
  end

  def teardown = @pair&.close

  def test_only_its_own_routes
    p = @pair
    p.exec(:b, 'ip link add d1 type dummy')
    p.exec(:b, 'ip addr add 10.9.2.1/24 dev d1')
    p.exec(:b, 'ip link set d1 up')
    p.exec(:a, "ip route add #{STATIC} via #{ADDR[:b]} metric 90 proto static")
    p.exec(:a, "ip route add #{LOOP[:b]} via #{RIP_VIA} metric 120 proto rip")
    p.exec(:a, "ip route add #{LEFTOVER} via #{ADDR[:b]} metric 90 proto 192")
    p.exec(:a, "ip route add 10.9.8.0/24 via #{ADDR[:b]} metric 90 proto static")

    p.start(:a)
    p.start(:b, interfaces: { 'd1' => { 'address' => '10.9.2.1/24', 'passive' => true } })
    ours = p.wait_for(20) { p.routes(:a, 'proto', '192').grep(/192\.0\.2\.2/).first }
    assert_equal "192.0.2.2 via #{ADDR[:b]} dev e0 metric 90", ours, p.log(:a)

    # 3: the leftover went, the other static stayed.
    refute p.routes(:a).any? { _1.start_with?('10.9.7.0/24') }, 'protocol 192 leftover deleted'
    assert_include p.routes(:a), "10.9.8.0/24 via #{ADDR[:b]} dev e0 proto static metric 90"

    # 2: RIP's beside ours, and ours preferred.
    assert_include p.routes(:a), "192.0.2.2 via #{RIP_VIA} dev e0 proto rip metric 120"
    assert_match(/192\.0\.2\.2 via #{ADDR[:b]} /, p.sh("ip -n #{p.ns[:a]} route get 192.0.2.2"))
    p.exec(:a, "ip route del #{LOOP[:b]} proto 192 metric 90")
    assert_match(/192\.0\.2\.2 via #{RIP_VIA} /, p.sh("ip -n #{p.ns[:a]} route get 192.0.2.2"), 'RIP\'s, without ours')
    p.exec(:a, "ip route add #{LOOP[:b]} via #{ADDR[:b]} metric 90 proto 192")

    # 1: the static at our metric stays; ours is refused, and said so.
    assert_include p.routes(:a), "#{STATIC} via #{ADDR[:b]} dev e0 proto static metric 90"
    row = p.wait_for(10) { p.cli(:a, 'show.routes')&.find { _1['prefix'] == STATIC } }
    assert_equal [false, "another route to #{STATIC} with metric 90 is in the kernel"], row.values_at('installed', 'error')
    assert_match(/#{Regexp.escape(STATIC)} not in the kernel/, p.log(:a))

    # B goes: our route goes, RIP's and the static stay.
    p.stop(:b)
    assert p.wait_for(10) { p.routes(:a, 'proto', '192').empty? }, p.routes(:a).join("\n")
    assert_include p.routes(:a), "192.0.2.2 via #{RIP_VIA} dev e0 proto rip metric 120"
    assert_include p.routes(:a), "#{STATIC} via #{ADDR[:b]} dev e0 proto static metric 90"
  end

  # A stopped eigrp4rd leaves none of its routes.
  def test_stop_takes_its_routes_out
    p = @pair
    %i[a b].each { p.start(_1) }
    assert p.wait_for(20) { p.routes(:a, 'proto', '192').any? }, p.log(:a)
    p.stop(:a)
    assert_empty p.routes(:a, 'proto', '192')
  end
end
