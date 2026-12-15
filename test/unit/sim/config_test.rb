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
require 'eigrp/sim/config'

class Sim_Config_Test < Test::Unit::TestCase
  include EIGRP::Sim

  FILE = { 'as' => 100, 'interfaces' => { 'eth1' => { 'address' => '10.0.1.2/24', 'delay' => 20 } } }.freeze

  def test_a_file
    c = Config.new(FILE.merge('hold_time' => 9, 'api' => '127.0.0.1:9000'))
    assert_equal [100, '127.0.0.1:9000', %w[eth1]], [c.as, c.api, c.interfaces.keys]
    assert_equal({ as: 100, k: [1, 0, 1, 0, 0, 0], sia_time: 180, hello_interval: 5, hold_time: 9, auth: {},
                   interfaces: { 'eth1' => { address: '10.0.1.2', bandwidth: 100_000, delay: 20, mtu: 1500 } } },
                 c.router_options('eth1'))
    assert_equal '127.0.0.1:8080', Config.new(FILE).api
  end

  def test_what_it_refuses
    [[{ 'socket' => '@x' }, /socket: that is eigrp4rd's file/],
     [{ 'kernel_metric' => 20 }, /kernel_metric: that is eigrp4rd's file/],
     [{ 'colour' => 'red' }, /unknown key colour; eigrp4r-sim's file takes as, k/],
     [{ 'interfaces' => { 'eth1' => { 'address' => '10.0.1.2/24', 'passive' => true } } }, /eth1: an injector's interface is not passive/],
     [{ 'interfaces' => { 'eth1' => { 'address' => '10.0.1.2' } } }, /needs its prefix length/]].each do |change, pattern|
      e = assert_raise(Config::Error, change.inspect) { Config.new(FILE.merge(change)) }
      assert_match(pattern, e.message)
    end
    assert_raise(Config::Error) { Config.new([]) }
  end
end
