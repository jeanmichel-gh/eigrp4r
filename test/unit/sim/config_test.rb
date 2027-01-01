#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of EIGRP4R.
# SPDX-License-Identifier: BSD-2-Clause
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
