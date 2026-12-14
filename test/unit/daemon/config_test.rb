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
require 'tmpdir'
require 'eigrp/daemon/config'

# eigrp4rd's file: what it takes, its defaults, and every refusal by
# name (the conventions, part 6).
class Config_Test < Test::Unit::TestCase
  include EIGRP::Daemon

  def config(**more)
    Config.new({ 'as' => 100, 'interfaces' => { 'eth1' => { 'address' => '10.0.1.1/24' } } }.merge(more.transform_keys(&:to_s)))
  end

  def refused(pattern, **more)
    e = assert_raise(Config::Error) { config(**more) }
    assert_match(pattern, e.message)
  end

  def test_defaults
    c = config
    assert_equal [100, [1, 0, 1, 0, 0, 0], 5, 15, 180, 4, 90, '@eigrp4rd'],
                 [c.as, c.k, c.hello_interval, c.hold_time, c.sia_time, c.max_paths, c.kernel_metric, c.socket]
    assert_equal({ 'eth1' => { address: '10.0.1.1', length: 24, bandwidth: 100_000, delay: 10, mtu: 1500, passive: false } },
                 c.interfaces)
  end

  def test_each_interface_subnet_is_a_network_and_passive_ones_form_no_neighbors
    c = config(interfaces: { 'eth1' => { 'address' => '10.0.1.1/24' },
                             'lo' => { 'address' => '192.0.2.1/32', 'passive' => true } })
    assert_equal({ 'eth1' => '10.0.1.0/24', 'lo' => '192.0.2.1/32' }, c.networks)
    assert_equal [['eth1'], ['lo']], [c.active, c.passive]
    assert_equal ['lo'], c.router_options[:passive]
    assert_equal({ address: '10.0.1.1', bandwidth: 100_000, delay: 10, mtu: 1500 }, c.router_options[:interfaces]['eth1'])
  end

  def with_auth(auth) = config(interfaces: { 'eth1' => { 'address' => '10.0.1.1/24', 'authentication' => auth } })

  def test_authentication_per_interface
    c = with_auth('mode' => 'md5', 'key' => 'secret')
    assert_equal EIGRP::Auth.new(type: :md5, key: 'secret', key_id: 1), c.router_options[:auth]['eth1']
    assert_equal({ mode: 'md5', key_id: 1 }, c.to_hash[:interfaces]['eth1'][:authentication], 'never the key')
    h = with_auth('mode' => 'hmac-sha-256', 'key' => 'secret', 'key_id' => 7).router_options[:auth]['eth1']
    assert_equal [:hmac_sha_256, 7], [h.type, h.key_id]
    assert_equal 0, with_auth('mode' => 'hmac-sha-256', 'key' => 'k').auth['eth1'].key_id, "FRR's"
    assert_empty config.auth
    refute_includes with_auth('mode' => 'md5', 'key' => 'secret').auth['eth1'].inspect, 'secret'
  end

  def test_authentication_refusals
    { /mode is md5 or hmac-sha-256, not "sha1"/ => { 'mode' => 'sha1', 'key' => 'k' },
      /key is a non-empty string/ => { 'mode' => 'md5', 'key' => '' },
      /unknown key of eth1 authentication keychain/ => { 'mode' => 'md5', 'key' => 'k', 'keychain' => 'KC' },
      /key_id is an integer from 0/ => { 'mode' => 'md5', 'key' => 'k', 'key_id' => -1 },
      /is a mapping with a mode and a key, not a String/ => 'secret' }.each do |pattern, auth|
      error = assert_raise(EIGRP::Daemon::Config::Error) { with_auth(auth) }
      assert_match pattern, error.message
    end
  end

  def test_to_hash_gives_the_address_as_written
    assert_equal '10.0.1.1/24', config.to_hash[:interfaces]['eth1'][:address]
  end

  def test_refusals
    refused(/unknown key colour/, colour: 1)
    refused(/unknown keys colour, size/, colour: 1, size: 2)
    refused(/authentication goes under an interface, not at the top/, authentication: {})
    refused(/redistribute is not built yet/, redistribute: [])
    refused(/kernel_metric is an integer from 1/, kernel_metric: 0)
    refused(/as is an integer from 1 to 65535, not 0/, as: 0)
    refused(/k is six integers/, k: [1, 0, 1])
    refused(/K2 is an integer from 0 to 255, not 256/, k: [1, 256, 1, 0, 0, 0])
    refused(/max_paths is an integer from 1 to 32/, max_paths: 0)
    refused(/hello_interval is a number of seconds/, hello_interval: 'fast')
    refused(/interfaces is a mapping/, interfaces: [])
    refused(/unknown key of interface eth1 colour/, interfaces: { 'eth1' => { 'address' => '10.0.1.1/24', 'colour' => 1 } })
    refused(/eth1 needs an address/, interfaces: { 'eth1' => {} })
    refused(/needs its prefix length/, interfaces: { 'eth1' => { 'address' => '10.0.1.1' } })
    refused(/is not IPv4/, interfaces: { 'eth1' => { 'address' => 'fe80::1/64' } })
    refused(/is not an IPv4 address/, interfaces: { 'eth1' => { 'address' => 'ten/24' } })
    refused(/eth1 passive is true or false/, interfaces: { 'eth1' => { 'address' => '10.0.1.1/24', 'passive' => 'yes' } })
    refused(/eth1 bandwidth is an integer/, interfaces: { 'eth1' => { 'address' => '10.0.1.1/24', 'bandwidth' => 0 } })
    e = assert_raise(Config::Error) { Config.new('interfaces' => { 'eth1' => { 'address' => '10.0.1.1/24' } }) }
    assert_match(/as is needed/, e.message)
    assert_raise(Config::Error) { Config.new([]) }
  end

  def test_load
    Dir.mktmpdir do |d|
      File.write("#{d}/r.yml", "as: 7\ninterfaces:\n  eth1: { address: 10.0.1.1/24, delay: 100 }\n")
      assert_equal [7, 100], [Config.load("#{d}/r.yml").as, Config.load("#{d}/r.yml").interfaces['eth1'][:delay]]
      File.write("#{d}/bad.yml", "as: [\n")
      assert_raise(Config::Error) { Config.load("#{d}/bad.yml") }
      assert_raise(Config::Error) { Config.load("#{d}/none.yml") }
    end
  end
end
