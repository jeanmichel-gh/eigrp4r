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

require 'socket'
require 'ipaddr'

module EIGRP
  module Daemon
    # eigrp4rd's sockets: one raw socket for protocol 88 on each interface
    # that is not passive, bound with SO_BINDTODEVICE and joined to
    # 224.0.0.10 there. Measured in eigrp.md ("What exists"): bound so,
    # a socket gets only its own link's datagrams, with the IP header.
    # Sent with TTL 1 and precedence 6 (TOS 0xc0), as FRR's eigrpd sends.
    #
    # One thread per socket reads and pushes
    # [:packet, interface, source, multicast, payload] to the loop; act
    # sends what the Core answers, from the loop's own thread.
    class Io
      PROTOCOL = 88
      GROUP = '224.0.0.10'

      # interfaces: { name => address }. push: the Runner's push.
      # open: (name, address) -> socket, replaced in tests.
      def initialize(interfaces:, push:, logger: ->(_l, _m) {}, open: method(:open_socket))
        @interfaces = interfaces
        @push = push
        @log = logger
        @open = open
        @sockets = {}
        @threads = []
      end

      def start
        @interfaces.each { |name, address| @sockets[name] = @open.call(name, address) }
        @threads = @sockets.map { |name, sock| Thread.new { read_loop(name, sock) } }
        self
      end

      # Transport::Send packets, in order.
      def act(sends)
        sends.each do |e|
          sock = @sockets[e.interface] or next
          dest = e.multicast? ? GROUP : e.to
          sock.send(e.packet.encode, 0, Socket.sockaddr_in(0, dest))
        rescue SystemCallError => err
          @log.call(:warn, "send on #{e.interface} to #{dest}: #{err.message}")
        end
      end

      def close
        @sockets.each_value { _1.close unless _1.closed? }
        @threads.each { _1.join(1) || _1.kill }
        @sockets.clear
      end

      # The IP header's source, destination and payload.
      def self.unwrap(data)
        ihl = (data.getbyte(0) & 0x0f) * 4
        [data.byteslice(12, 4).unpack('C4').join('.'), data.byteslice(16, 4).unpack('C4').join('.'),
         data.byteslice(ihl..)]
      end

      private

      def read_loop(name, sock)
        loop do
          data = sock.recv(65_535)
          source, dest, payload = Io.unwrap(data)
          @push.call([:packet, name, source, dest == GROUP, payload])
        end
      rescue IOError, SystemCallError => e
        @log.call(:error, "#{name}: the socket stopped: #{e.message}") unless sock.closed?
      end

      def open_socket(name, address)
        sock = Socket.new(Socket::AF_INET, Socket::SOCK_RAW, PROTOCOL)
        sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_BINDTODEVICE, name)
        sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_ADD_MEMBERSHIP, IPAddr.new(GROUP).hton + IPAddr.new(address).hton)
        sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_MULTICAST_IF, IPAddr.new(address).hton)
        sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_MULTICAST_LOOP, [0].pack('C'))
        sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_MULTICAST_TTL, [1].pack('C'))
        sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_TTL, 1)
        sock.setsockopt(Socket::IPPROTO_IP, Socket::IP_TOS, 0xc0)
        sock
      rescue SystemCallError => e
        sock&.close
        raise e.class, "#{name} (#{address}): #{e.message}"
      end
    end
  end
end
