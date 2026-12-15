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
require 'stringio'
require 'eigrp/daemon/server'
require 'eigrp/daemon/client'
require_relative '../../support/fake_netlink'

# eigrp4rd, the program: its options, a file it refuses, one daemon per
# namespace, and a run with its API answering, with datagram socket
# pairs in place of the raw sockets.
class Server_Test < Test::Unit::TestCase
  include EIGRP::Daemon

  FILE = "as: 100\ninterfaces:\n  e0: { address: 10.0.12.1/24 }\n  lo: { address: 192.0.2.1/32, passive: true }\n"

  def server
    @out = StringIO.new
    @err = StringIO.new
    Server.new(@out, @err)
  end

  def file(text = FILE)
    path = File.join(@dir, 'r.yml')
    File.write(path, text)
    path
  end

  def setup = @dir = Dir.mktmpdir
  def teardown = FileUtils.rm_rf(@dir)

  def test_options
    assert_equal 0, server.start(%w[-v])
    assert_equal "#{EIGRP::VERSION}\n", @out.string
    assert_equal 0, server.start(%w[-h])
    assert_match(/Usage: eigrp4rd -f FILE/, @out.string)
    assert_equal 1, server.start([])
    assert_match(/Usage/, @err.string)
    assert_equal 1, server.start(%w[-f])
  end

  def test_a_file_refused_exits_1_with_its_reason
    assert_equal 1, server.start(['-f', file("as: 100\ncolour: red\ninterfaces: {}\n")])
    assert_equal "eigrp4rd: unknown key colour\n", @err.string
    assert_equal 1, server.start(['-f', File.join(@dir, 'none.yml')])
    assert_match(/No such file/, @err.string)
  end

  def test_one_per_namespace
    lock = UNIXServer.new(Server::LOCK)
    assert_equal 1, server.start(['-f', file])
    assert_match(/has an eigrp4rd already/, @err.string)
  ensure
    lock&.close
  end

  def test_a_run_answers_on_its_socket_and_says_goodbye_when_stopped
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
    sock = "@eigrp4rd-server-test-#{Process.pid}"
    status = nil
    t = Thread.new { status = server.start(['-f', file, '-s', sock, '--log', File.join(@dir, 'log')], {}, stop: stop, open: open, netlink: FakeNetlink.new) }
    client = connect(sock, t)
    assert_equal %w[e0 lo], client.call('show.interfaces', {}).map { _1['name'] }
    assert_equal ['e0'], peers.keys, 'no socket on the passive interface'
    first = EIGRP::Packet.new(peers['e0'].recv(65_535))
    assert_equal :hello, first.opcode
    client.close
    stop << true
    assert t.join(5), 'it stopped'
    assert_equal 0, status
    last = nil
    while peers['e0'].wait_readable(0)
      last = EIGRP::Packet.new(peers['e0'].recv(65_535))
    end
    assert_equal EIGRP::Transport::GOODBYE_K, last.tlvs.first.k
    assert_match(/eigrp4rd #{Regexp.escape(EIGRP::VERSION)} AS 100 on e0 answers on #{sock}/,
                 File.read(File.join(@dir, 'log')))
  ensure
    stop << true if t&.alive?
    t&.join(5)
  end

  # The server binds its socket on its own thread: try until it answers,
  # for 5 s.
  def connect(sock, thread)
    100.times do
      return Client.new(sock, {}).tap { _1.call('api.info', {}) }
    rescue Client::Error, SystemCallError
      raise "eigrp4rd stopped: #{@err.string}" unless thread.alive?

      thread.join(0.05)
    end
    raise "no answer on #{sock}"
  end
end
