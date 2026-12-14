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
require 'eigrp/packet'
require_relative '../support/pcap'

# tcpdump 4.99 reads our octets as we do (-vv): the header's words, which
# Packet#to_s copies, and the TLVs it decodes. It runs where tcpdump is
# installed, as on CI's runners, and omits elsewhere unless
# EIGRP4R_REQUIRE_TCPDUMP is set.
class Tcpdump_Test < Test::Unit::TestCase
  include EIGRP

  def tcpdump(packets)
    path = ENV.fetch('PATH', '').split(':').map { File.join(_1, 'tcpdump') }.find { File.executable?(_1) }
    if path.nil?
      flunk 'tcpdump is not installed' if ENV['EIGRP4R_REQUIRE_TCPDUMP']
      omit 'tcpdump is not installed'
    end
    Dir.mktmpdir do |dir|
      file = File.join(dir, 'eigrp.pcap')
      Pcap.write(file, packets.map(&:encode))
      `#{path} -r #{file} -n -vv 2>/dev/null`.lines.grep(/EIGRP v|TLV|prefix|holdtime|version|origin/).map(&:strip)
    end
  end

  def test_the_header_as_tcpdump_prints_it
    packets = Packet::TCPDUMP_OPCODES.map { Packet.new(opcode: _1, as: 100, sequence: 3, ack: 2) } +
              [Packet.new(opcode: :update, flags: %i[init cr rs eot], as: 1)]
    lines = tcpdump(packets)
    assert_equal packets.size, lines.size
    packets.zip(lines).each do |pk, line|
      assert_equal line, pk.to_s.sub(/, seq: .*/, ''), 'the first line'
    end
  end

  def test_tcpdump_reads_our_tlvs
    pk = Packet.new(opcode: :update, as: 100, sequence: 2, tlvs: [
                      { type: :parameter, hold_time: 15 },
                      { type: :software_version, vendor_major: 0, vendor_minor: 1 },
                      { type: :ipv4_internal, delay: 2560, bandwidth: 25_600, mtu: 1500, hop_count: 1, prefix: '192.0.2.0/24' },
                      { type: :ipv4_external, origin_router: '10.0.0.3', external_protocol: :static,
                        delay: 2560, bandwidth: 25_600, prefix: '203.0.113.3/32' }
                    ])
    out = tcpdump([pk]).join("\n")
    assert_match(/holdtime: 15s, k1 1, k2 0, k3 1, k4 0, k5 0/, out)
    assert_match(/IOS version: 0\.1, EIGRP version 1\.2/, out)
    assert_match(%r{IPv4 prefix:\s+192\.0\.2\.0/24, nexthop: self}, out)
    assert_match(%r{IPv4 prefix:\s+203\.0\.113\.3/32, nexthop: self}, out)
    assert_match(/origin-router 10\.0\.0\.3, origin-as 0, origin-proto Static/, out)
  end
end
