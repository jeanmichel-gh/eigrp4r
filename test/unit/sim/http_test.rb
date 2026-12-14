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
require 'json'
require 'net/http'
require 'eigrp/runtime/clock'
require 'eigrp/sim/http'

class Sim_Http_Test < Test::Unit::TestCase
  include EIGRP

  def setup
    config = Sim::Config.new('as' => 100, 'interfaces' => { 'eth1' => { 'address' => '10.0.1.2/24' } })
    @sends = []
    @injector = Sim::Injector.new(config: config, clock: Runtime::ManualClock.new, out: ->(s) { @sends.concat(s) })
    @http = Sim::Http.new(@injector, port: 0)
  end

  def teardown = @http.stop

  POST = { 'x-eigrp4r' => 'routescope' }.freeze

  def test_reads_and_actions
    status, answer = @http.handle('GET', '/api')
    assert_equal 200, status
    assert_equal ['/api/behave', '/api/fault', '/api/neighbor', '/api/routes', '/api/send', '/api/stop'],
                 answer[:actions].keys
    assert_equal 'X-EIGRP4R: routescope', answer[:post_header]
    assert_equal [200, 100], [@http.handle('GET', '/api/status')[0], @http.handle('GET', '/api/status')[1][:as]]
    assert_equal 200, @http.handle('GET', '/api/catalog')[0]
    assert_equal 200, @http.handle('GET', '/api/events?since=0')[0]
    status, answer = @http.handle('POST', '/api/neighbor', POST, '{"routes":[{"prefix":"198.18.0.0/24"}]}')
    assert_equal [200, ['198.18.0.0/24']], [status, answer[:routes].map { _1[:prefix] }]
    assert_equal [:hello], @sends.map { _1.packet.opcode }, 'its first HELLO went out at once'
  end

  def test_what_is_refused
    assert_equal 403, @http.handle('POST', '/api/neighbor', {}, '{}')[0]
    assert_equal 403, @http.handle('POST', '/api/neighbor', { 'x-eigrp4r' => 'other' }, '{}')[0]
    assert_equal 405, @http.handle('GET', '/api/neighbor')[0]
    assert_equal 405, @http.handle('POST', '/api/status', POST)[0]
    assert_equal 404, @http.handle('GET', '/api/peer')[0]
    assert_equal 400, @http.handle('POST', '/api/neighbor', POST, '{"routes":')[0]
    assert_equal 400, @http.handle('POST', '/api/neighbor', POST, '[1]')[0]
    assert_equal 400, @http.handle('GET', '/api/events?since=x')[0]
    assert_equal 200, @http.handle('POST', '/api/neighbor', POST, '{}')[0]
    status, answer = @http.handle('POST', '/api/neighbor', POST, '{}')
    assert_equal [409, 'a neighbor runs on eth1; stop it first'], [status, answer[:error]]
  end

  # Over a socket, with the header as Net::HTTP capitalises it.
  def test_over_tcp
    @http.start
    Net::HTTP.start('127.0.0.1', @http.port) do |h|
      assert_equal 100, JSON.parse(h.get('/api/status').body)['as']
      res = h.post('/api/neighbor', '{}', 'X-EIGRP4R' => 'routescope', 'Content-Type' => 'application/json')
      assert_equal ['200', nil], [res.code, JSON.parse(res.body)['behaviour']]
      assert_equal '403', h.post('/api/stop', '{}').code
    end
  end
end
