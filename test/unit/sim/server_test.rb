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
require 'net/http'
require 'socket'
require 'stringio'
require 'eigrp/sim/server'

class Sim_Server_Test < Test::Unit::TestCase
  include EIGRP

  FILE = "as: 100\ninterfaces:\n  eth1: { address: 10.0.1.2/24 }\napi: 127.0.0.1:0\n"

  def server
    @out = StringIO.new
    @err = StringIO.new
    Sim::Server.new(@out, @err)
  end

  def file(text = FILE)
    path = File.join(@dir, 'sim.yml')
    File.write(path, text)
    path
  end

  def setup = @dir = Dir.mktmpdir
  def teardown = FileUtils.rm_rf(@dir)

  def test_options
    assert_equal 0, server.start(%w[-v])
    assert_equal "#{EIGRP::VERSION}\n", @out.string
    assert_equal 0, server.start(%w[-h])
    assert_match(/Usage: eigrp4r-sim -f FILE/, @out.string)
    assert_equal 1, server.start([])
    assert_equal 1, server.start(%w[-f])
    assert_equal 1, server.start(['-f', file("as: 100\nsocket: '@x'\ninterfaces: {}\n")])
    assert_match(/eigrp4r-sim: socket: that is eigrp4rd's file/, @err.string)
  end

  # A run on fake sockets: the API answers, a neighbor's HELLO goes out on
  # its interface, and a stop says goodbye.
  def test_a_run
    peers = {}
    open = lambda do |name, _address|
      ours, theirs = UNIXSocket.pair(:DGRAM)
      peers[name] = theirs
      fake = Object.new
      fake.define_singleton_method(:send) { |octets, _f, _to| ours.send(octets, 0) }
      fake.define_singleton_method(:recv) { |n| ours.recv(n) }
      fake.define_singleton_method(:close) { ours.close }
      fake.define_singleton_method(:closed?) { ours.closed? }
      fake
    end
    stop = Thread::Queue.new
    started = Thread::Queue.new
    status = nil
    t = Thread.new do
      status = server.start(['-f', file, '--log', File.join(@dir, 'log')], stop: stop, open: open,
                                                                              on_start: ->(http) { started << http.port })
    end
    port = started.pop(timeout: 5)
    assert port, "it started: #{@err.string}"
    Net::HTTP.start('127.0.0.1', port) do |h|
      assert_equal ['eth1'], JSON.parse(h.get('/api/status').body)['interfaces'].map { _1['name'] }
      res = h.post('/api/neighbor', '{}', 'X-EIGRP4R' => 'routescope')
      assert_equal '200', res.code
    end
    assert_equal :hello, Packet.new(peers['eth1'].recv(65_535)).opcode
    stop << true
    assert t.join(5), 'it stopped'
    assert_equal 0, status
    last = Packet.new(peers['eth1'].recv(65_535)) while peers['eth1'].wait_readable(0.5)
    assert last&.goodbye?, 'a goodbye at the stop'
    assert_match(/eigrp4r-sim #{Regexp.escape(EIGRP::VERSION)} AS 100 on eth1: API on/, File.read(File.join(@dir, 'log')))
  end
end
