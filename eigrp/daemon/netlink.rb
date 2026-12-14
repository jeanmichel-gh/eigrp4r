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
require 'io/wait'
require 'eigrp/runtime/clock'

module EIGRP
  module Daemon
    # The kernel's IPv4 routing table over rtnetlink, in plain Ruby: the
    # IPv4 half of ospfv2's Fib::Netlink, without its label routes.
    #
    #   nl = Netlink.new
    #   nl.add(Netlink::Route.new('10.9.0.0/24', [['10.0.12.2', 'eth1']], 90))
    #   nl.dump      # our routes: protocol 192, the main table
    #   nl.delete(route)
    #
    # Our routes carry protocol 192, which the kernel names eigrp
    # (/etc/iproute2/rt_protos), so we only ever see and change our own. A
    # new route goes in with NLM_F_EXCL: it never overwrites another
    # protocol's route to the same prefix at the same metric. Only a
    # route already ours is replaced. Equal-cost next hops go in as one
    # multipath route. Needs CAP_NET_ADMIN.
    class Netlink
      class Error < StandardError; end

      # Each next hop [via, interface]; metric is the kernel's priority.
      Route = Struct.new(:prefix, :next_hops, :metric)

      PROTOCOL = 192
      # The kernel's own (0 to 4), and those of the other routers of a lab:
      # the kernel's names for BGP, IS-IS, OSPF and RIP, zebra and BIRD,
      # and ospfd's 89 and ldp4rd's 193 (ospfv2, ldp4r).
      OTHERS = { 11 => 'zebra', 12 => 'bird', 89 => 'ospfd', 186 => 'bgp', 187 => 'isis', 188 => 'ospf',
                 189 => 'rip', 193 => 'ldp4rd' }.freeze

      AF_NETLINK = 16
      NETLINK_ROUTE = 0
      RTM_NEWROUTE = 24
      RTM_DELROUTE = 25
      RTM_GETROUTE = 26
      NLMSG_ERROR = 2
      NLMSG_DONE = 3
      NLM_F_REQUEST = 0x1
      NLM_F_MULTI = 0x2
      NLM_F_ACK = 0x4
      NLM_F_REPLACE = 0x100
      NLM_F_EXCL = 0x200
      NLM_F_CREATE = 0x400
      NLM_F_DUMP = 0x300
      RTA_DST = 1
      RTA_OIF = 4
      RTA_GATEWAY = 5
      RTA_PRIORITY = 6
      RTA_MULTIPATH = 9
      RTA_TABLE = 15
      RTN_UNICAST = 1
      RT_TABLE_MAIN = 254
      RECV = 1 << 16
      TIMEOUT = 1.0
      ADDR = [AF_NETLINK, 0, 0, 0].pack('SSLL').freeze

      attr_reader :protocol

      # links: ->() { { "eth1" => ifindex } }, the host's by default.
      # socket: a netlink socket, a fake in tests.
      def initialize(protocol: PROTOCOL, links: nil, socket: nil, timeout: TIMEOUT)
        raise ArgumentError, "protocol #{protocol} is the kernel's own (5 to 255)" unless protocol.between?(5, 255)
        raise ArgumentError, "protocol #{protocol} is #{OTHERS[protocol]}'s" if OTHERS.key?(protocol)

        @protocol = protocol
        @links = links || -> { Socket.getifaddrs.to_h { [_1.name, _1.ifindex] } }
        @timeout = timeout
        @clock = Runtime::MonotonicClock.new
        @seq = 0
        @lock = Mutex.new
        @sock = socket || open
      end

      # A route new to us. Refused if the kernel has a route to the prefix
      # at this metric already, whoever it belongs to.
      def add(route)
        request(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, encode(route, hops: true))
      rescue Error => e
        raise unless e.message.start_with?('File exists')

        raise Error, "another route to #{route.prefix} with metric #{route.metric} is in the kernel"
      end

      # A route that is ours already. If it has gone, it is added again.
      def replace(route)
        request(RTM_NEWROUTE, NLM_F_REPLACE, encode(route, hops: true))
      rescue Error => e
        raise unless e.message.start_with?('No such file or directory')

        add(route)
      end

      def delete(route)
        request(RTM_DELROUTE, 0, encode(route, hops: false))
      rescue Error => e
        raise unless e.message.start_with?('No such process') # ESRCH: gone already
      end

      # Our routes in the main table. +protocols+ reads others' instead,
      # read only.
      def dump(protocols: [@protocol])
        names = @links.call.invert
        msgs = @lock.synchronize { collect(send_msg(RTM_GETROUTE, NLM_F_DUMP, rtmsg(0, 0))) }
        msgs.filter_map { |type, body| decode(body, names, protocols) if type == RTM_NEWROUTE }
      end

      def close
        @sock.close unless @sock.closed?
      end

      private

      def open
        sock = Socket.new(AF_NETLINK, Socket::SOCK_RAW, NETLINK_ROUTE)
        sock.setsockopt(Socket::SOL_SOCKET, Socket::SO_RCVBUF, 1 << 20)
        sock.bind(ADDR)
        sock
      rescue SystemCallError => e
        sock&.close
        raise Error, "netlink: #{e.message}"
      end

      def rtmsg(dst_len, protocol)
        [Socket::AF_INET, dst_len, 0, 0, RT_TABLE_MAIN, protocol, 0, protocol.zero? ? 0 : RTN_UNICAST, 0].pack('CCCCCCCCL')
      end

      def attr(type, data)
        len = 4 + data.bytesize
        [len, type].pack('SS') + data + ("\0" * ((4 - (len % 4)) % 4))
      end

      def ifindex(name)
        @links.call[name] or raise Error, "no interface #{name}"
      end

      def encode(route, hops:)
        address, length = route.prefix.split('/')
        body = rtmsg(Integer(length), @protocol)
        body << attr(RTA_TABLE, [RT_TABLE_MAIN].pack('L'))
        body << attr(RTA_DST, IPAddr.new(address).hton)
        body << attr(RTA_PRIORITY, [route.metric].pack('L'))
        return body unless hops

        if route.next_hops.size == 1
          via, name = route.next_hops.first
          body << attr(RTA_GATEWAY, IPAddr.new(via).hton) << attr(RTA_OIF, [ifindex(name)].pack('l'))
        else
          body << attr(RTA_MULTIPATH, route.next_hops.map do |via, name|
            gw = attr(RTA_GATEWAY, IPAddr.new(via).hton)
            [8 + gw.bytesize, 0, 0, ifindex(name)].pack('SCCl') + gw
          end.join)
        end
        body
      end

      def request(type, flags, body)
        @lock.synchronize { collect(send_msg(type, flags | NLM_F_ACK, body)) }
        nil
      end

      def send_msg(type, flags, body)
        @seq = (@seq + 1) & 0xffff_ffff
        @sock.send([16 + body.bytesize, type, flags | NLM_F_REQUEST, @seq, 0].pack('LSSLL') + body, 0, ADDR)
        @seq
      rescue SystemCallError => e
        raise Error, e.message
      end

      # The replies to +seq+, until its ack, an error or a dump's end.
      def collect(seq)
        out = []
        deadline = @clock.now + @timeout
        loop do
          each_reply(receive(deadline)) do |type, flags, mseq, body|
            next unless mseq == seq

            case type
            when NLMSG_ERROR
              err = body.unpack1('l')
              raise Error, SystemCallError.new(nil, -err).message.sub(/ - .*\z/, '') unless err.zero?

              return out
            when NLMSG_DONE then return out
            else
              out << [type, body]
              return out if (flags & NLM_F_MULTI).zero?
            end
          end
        end
      end

      def receive(deadline)
        loop do
          left = deadline - @clock.now
          raise Error, "no reply from the kernel within #{@timeout} s" if left <= 0

          data = @sock.recv_nonblock(RECV, exception: false)
          return data unless data == :wait_readable
          raise Error, "no reply from the kernel within #{@timeout} s" unless @sock.wait_readable(left)
        end
      rescue SystemCallError => e
        raise Error, e.message
      end

      def each_reply(data)
        off = 0
        while off + 16 <= data.bytesize
          len, type, flags, mseq, = data.byteslice(off, 16).unpack('LSSLL')
          break if len < 16

          yield type, flags, mseq, data.byteslice(off + 16, len - 16)
          off += (len + 3) & ~3
        end
      end

      def attrs(data)
        out = {}
        off = 0
        while off + 4 <= data.bytesize
          len, type = data.byteslice(off, 4).unpack('SS')
          break if len < 4

          out[type & 0x3fff] = data.byteslice(off + 4, len - 4)
          off += (len + 3) & ~3
        end
        out
      end

      def decode(body, names, protocols)
        family, dst_len, _, _, table, protocol, _, type, = body.unpack('CCCCCCCCL')
        return nil unless family == Socket::AF_INET && protocols.include?(protocol) && type == RTN_UNICAST

        a = attrs(body.byteslice(12..))
        table = a[RTA_TABLE].unpack1('L') if a[RTA_TABLE]
        return nil unless table == RT_TABLE_MAIN

        dst = a[RTA_DST] ? IPAddr.ntop(a[RTA_DST]) : '0.0.0.0'
        hops = if a[RTA_MULTIPATH] then multipath(a[RTA_MULTIPATH], names)
               else [[a[RTA_GATEWAY] && IPAddr.ntop(a[RTA_GATEWAY]), names[a[RTA_OIF]&.unpack1('l')]]]
               end
        Route.new("#{dst}/#{dst_len}", hops, a[RTA_PRIORITY]&.unpack1('L') || 0)
      end

      def multipath(data, names)
        hops = []
        off = 0
        while off + 8 <= data.bytesize
          len, _, _, index = data.byteslice(off, 8).unpack('SCCl')
          break if len < 8

          gw = attrs(data.byteslice(off + 8, len - 8))[RTA_GATEWAY]
          hops << [gw && IPAddr.ntop(gw), names[index]]
          off += (len + 3) & ~3
        end
        hops
      end
    end
  end
end
