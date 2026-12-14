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
require 'json'
require 'eigrp/daemon/runner'
require 'eigrp/daemon/api'
require_relative '../../support/core_pair'

# eigrp4rd's API on a Core whose neighbor is up, each method as
# routescope calls it, through the JSON a socket carries.
class Api_Test < Test::Unit::TestCase
  include EIGRP

  class Io
    attr_reader :acted

    def initialize = @acted = []
    def act(sends) = @acted.concat(sends)
  end

  def setup
    @pair = CorePair.new
    @pair.start
    @io = Io.new
    @runner = Daemon::Runner.new(core: @pair.a, io: @io)
    @api = Daemon::Api.new(@runner, path: "\0eigrp4rd-unit")
  end

  def call(method, params = {}, uid: :internal)
    JSON.parse(JSON.generate(@api.handle({ 'id' => 1, 'method' => method, 'params' => params }, peer_uid: uid)))
  end

  def test_api_info_for_routescopes_contract
    r = call('api.info')['result']
    assert_equal EIGRP::VERSION, r['version']
    assert_equal %w[api.info clear.neighbors events.subscribe events.unsubscribe show.configuration show.interfaces
                    show.neighbors show.routes show.topology], r['methods']
    assert_equal %w[neighbor route dual finding config overflow], r['event_kinds']
    assert_operator r['event_seq'], :>, 0
  end

  def test_show_topology_all_or_one
    assert_equal %w[10.0.12.0/24 192.0.2.1/32 192.0.2.2/32], call('show.topology')['result'].map { _1['prefix'] }.sort
    assert_equal ['10.0.12.2'], call('show.topology', { 'prefix' => '192.0.2.2/32' })['result'].first['successors']
    assert_match(/no destination 10.9.9.0\/24/, call('show.topology', { 'prefix' => '10.9.9.0/24' })['error'])
  end

  def test_show_neighbors_all_or_one
    assert_equal [%w[10.0.12.2 up]], call('show.neighbors')['result'].map { [_1['address'], _1['state']] }
    assert_empty call('show.neighbors', { 'address' => '10.0.12.7' })['result']
  end

  def test_the_other_shows
    assert_equal %w[e0 lo], call('show.interfaces')['result'].map { _1['name'] }
    assert_equal [{ 'prefix' => '192.0.2.2/32', 'next_hops' => [{ 'via' => '10.0.12.2', 'interface' => 'e0' }] }],
                 call('show.routes')['result']
    assert_equal 100, call('show.configuration')['result']['as']
  end

  def test_clear_neighbors
    assert_equal({ 'cleared' => ['10.0.12.2'] }, call('clear.neighbors', { 'address' => '10.0.12.2' })['result'])
    assert_empty call('show.neighbors')['result'], 'forgotten until its next HELLO'
    assert_empty call('show.routes')['result']
    assert_match(/no neighbor 10.0.12.7/, call('clear.neighbors', { 'address' => '10.0.12.7' })['error'])
  end

  def test_clear_neighbors_needs_an_allowed_user
    other = Process.uid + 1
    r = call('clear.neighbors', {}, uid: other)
    assert_equal "clear.neighbors changes eigrp4rd's state: it is for uid #{[0, Process.uid].uniq.join(' or ')}, " \
                 "not #{other}", r['error']
    assert_empty @io.acted
    assert call('show.routes', {}, uid: other).key?('result'), 'reads are for anyone'
  end

  def test_a_bad_request_is_answered
    assert_match(/unknown method "show.foo"/, call('show.foo')['error'])
    assert_match(/is a stream/, call('events.subscribe')['error'])
  end

  def test_over_the_socket_with_a_stream
    path = "\0eigrp4rd-unit-#{Process.pid}"
    api = Daemon::Api.new(@runner, path: path).start
    c = UNIXSocket.new(path)
    c.puts JSON.generate('id' => 1, 'method' => 'show.neighbors')
    assert_equal '10.0.12.2', JSON.parse(c.gets)['result'].first['address']
    c.puts JSON.generate('id' => 2, 'method' => 'events.subscribe', 'params' => { 'kinds' => ['neighbor'], 'since' => 0 })
    assert_equal 2, JSON.parse(c.gets)['result']['replayed']
    assert_equal %w[pending up], 2.times.map { JSON.parse(c.gets).dig('event', 'data', 'state') }
  ensure
    c&.close
    api&.stop
  end

  def test_a_failed_bind_leaves_the_others_socket
    Dir.mktmpdir do |d|
      path = File.join(d, 'eigrp4rd.sock')
      first = Daemon::Api.new(@runner, path: path).start
      second = Daemon::Api.new(@runner, path: path)
      assert_raise(Daemon::Api::InUse) { second.start }
      second.stop
      assert File.socket?(path), 'the first one still answers there'
      first.stop
      refute File.exist?(path), 'its own goes when it stops'
    end
  end
end
