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
require 'socket'
require 'eigrp4r'
require 'eigrp/daemon/io'

# eigrp4rd's sockets, with a datagram socket pair in place of each raw
# socket: what a reader pushes, and where a send goes. The raw sockets
# themselves run in test/interop/daemon_test.rb.
class Io_Test < Test::Unit::TestCase
  include EIGRP

  # A raw socket answers recv with the IP header first, then the packet.
  def ip(source, dest, payload, ihl: 5)
    [0x40 | ihl, 0xc0, 20 + payload.bytesize, 0, 0, 1, 88, 0].pack('CCnnnCCn') +
      IPAddr.new(source).hton + IPAddr.new(dest).hton + ("\0" * ((ihl - 5) * 4)) + payload
  end

  class Sock
    attr_reader :sent

    def initialize(inner)
      @inner = inner
      @sent = []
    end

    def send(octets, _flags, to) = @sent << [octets, Addrinfo.new(to).ip_address]
    def recv(n) = @inner.recv(n)
    def close = @inner.close
    def closed? = @inner.closed?
  end

  def setup
    @pushed = Thread::Queue.new
    @pairs = {}
    open = lambda do |name, _address|
      ours, theirs = UNIXSocket.pair(:DGRAM)
      @pairs[name] = theirs
      Sock.new(ours)
    end
    @io = Daemon::Io.new(interfaces: { 'e0' => '10.0.12.1', 'e1' => '10.0.13.1' }, push: ->(j) { @pushed << j },
                         open: open).start
  end

  def teardown = @io.close

  def test_unwrap
    assert_equal ['10.0.12.2', '224.0.0.10', 'abc'], Daemon::Io.unwrap(ip('10.0.12.2', '224.0.0.10', 'abc'))
    assert_equal 'abc', Daemon::Io.unwrap(ip('10.0.12.2', '10.0.12.1', 'abc', ihl: 6))[2], 'options are skipped'
  end

  def test_each_interface_reads_on_its_own
    @pairs['e1'].send(ip('10.0.13.2', '224.0.0.10', 'x'), 0)
    @pairs['e0'].send(ip('10.0.12.2', '10.0.12.1', 'y'), 0)
    got = 2.times.map { @pushed.pop(timeout: 2) }.sort_by { _1[1] }
    assert_equal [[:packet, 'e0', '10.0.12.2', false, 'y'], [:packet, 'e1', '10.0.13.2', true, 'x']], got
  end

  def test_act_sends_on_the_interface_to_the_group_or_the_neighbor
    hello = Packet.new(opcode: :hello, as: 100, tlvs: [{ type: :parameter }])
    @io.act([Transport::Send.new(hello, 'e0', :multicast), Transport::Send.new(hello, 'e1', '10.0.13.2'),
             Transport::Send.new(hello, 'nowhere', :multicast)])
    sock = ->(n) { @io.instance_variable_get(:@sockets)[n] }
    assert_equal [[hello.encode, '224.0.0.10']], sock.('e0').sent
    assert_equal [[hello.encode, '10.0.13.2']], sock.('e1').sent
  end
end
