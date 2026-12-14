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
require_relative 'sim_pair'

# eigrp4r-sim on raw sockets against eigrp4rd, each in a network
# namespace: a neighbor with a route, a fault, a behaviour, and the
# goodbye at TERM. Root, as the interop tier; EIGRP4R_REQUIRE_FRR makes a
# run that cannot fail.
class Sim_Interop_Test < Test::Unit::TestCase
  ADDR = Pair::ADDR
  ROUTE = '198.18.0.0/24'

  def setup
    if (why = Pair.missing)
      flunk "EIGRP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['EIGRP4R_REQUIRE_FRR']
      omit(why)
    end
    @pair = SimPair.new('sm')
  end

  def teardown = @pair&.close

  def post(...) = @pair.post(...)

  def sim_log = @pair.sim_log

  def neighbor = @pair.cli(:a, 'show.neighbors')&.find { _1['address'] == ADDR[:b] }

  def test_the_sim_against_eigrp4rd
    @pair.start(:a)
    @pair.start_sim
    post('/api/neighbor', 'routes' => [{ 'prefix' => ROUTE, 'delay' => 100 }])
    assert @pair.wait_for(10) { neighbor&.fetch('state') == 'up' }, "no neighbor: #{@pair.log(:a)}"
    installed = @pair.wait_for(10) { @pair.routes(:a, 'proto', '192').find { _1.start_with?(ROUTE) } }
    assert_equal "#{ROUTE} via #{ADDR[:b]} dev e0 metric 90", installed, @pair.routes(:a).join("\n")
    assert_equal 53_760, @pair.cli(:a, 'show.topology', "prefix=#{ROUTE}").first['fd']

    answer = post('/api/fault', 'case' => 'duplicate')
    assert_equal 'discard_and_ack', answer['expect']
    assert @pair.wait_for(5) { @pair.log(:a).include?("duplicate: sequence #{answer['sequences'].first}") },
           @pair.log(:a)

    post('/api/behave', 'name' => 'silent', 'after' => 0)
    assert @pair.wait_for(8) { @pair.log(:a).include?("#{ADDR[:b]} on e0 down: hold_time_expired") }, @pair.log(:a)
    post('/api/stop', 'script' => true)
    assert @pair.wait_for(10) { neighbor&.fetch('state') == 'up' }, 'up again once its HELLOs come back'

    @pair.stop_sim
    assert @pair.wait_for(5) { @pair.log(:a).include?("#{ADDR[:b]} on e0 down: goodbye") }, @pair.log(:a)
    assert_match(/eigrp4r-sim stopping/, sim_log)
  end
end
