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

require 'eigrp/codec'

# The EIGRP packets of a capture, and a capture of our own packets for
# tcpdump to read. Only what the fixtures need: Ethernet and IPv4, as
# tcpdump -w writes on Linux, no VLAN, no IPv6.
module Pcap
  Packet = Struct.new(:source, :destination, :payload)

  module_function

  def eigrp(path)
    data = File.binread(path)
    off = 24
    out = []
    while off < data.bytesize
      incl = data.byteslice(off + 8, 4).unpack1('V')
      frame = data.byteslice(off + 16, incl)
      off += 16 + incl
      ip = frame.byteslice(14..)
      next unless ip.getbyte(9) == 88

      ihl = (ip.getbyte(0) & 0x0f) * 4
      out << Packet.new(ip.byteslice(12, 4).bytes.join('.'), ip.byteslice(16, 4).bytes.join('.'), ip.byteslice(ihl..))
    end
    out
  end

  # A pcap of each payload in IPv4 protocol 88 from 10.0.0.1 to
  # 224.0.0.10, in Ethernet.
  def write(path, payloads)
    out = [0xa1b2c3d4, 2, 4, 0, 0, 65_535, 1].pack('VvvVVVV')
    payloads.each do |payload|
      ip = [0x45, 0xc0, 20 + payload.bytesize, 0, 0, 1, 88, 0, 10, 0, 0, 1, 224, 0, 0, 10].pack('CCnnnCCnC4C4')
      ip[10, 2] = [EIGRP::Codec.checksum(ip)].pack('n')
      frame = ["01005e00000a", "020000000001"].pack('H12H12') + [0x0800].pack('n') + ip + payload
      out << [0, 0, frame.bytesize, frame.bytesize].pack('VVVV') + frame
    end
    File.binwrite(path, out)
  end
end
