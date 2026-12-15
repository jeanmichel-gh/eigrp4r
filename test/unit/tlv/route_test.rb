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
require 'eigrp/tlv'

class Route_Test < Test::Unit::TestCase
  include EIGRP

  def hex(s) = [s.delete(' ')].pack('H*')

  # FRR's eigrpd 10.7.1, test/fixtures/frr-plain.pcap: a connected /32
  # on a 100 Mb/s interface with delay 10. Its MTU goes out as 1.
  FRR = '0102 001d 00000000 00000a00 00006400 000001 00 ff 01 00 00 20 c0000201'

  def test_ipv4_internal_as_frr_sends_it
    t = TLV.new(hex(FRR))
    assert_instance_of TLV::Ipv4Internal, t
    assert_equal({ type: :ipv4_internal, delay: 2560, bandwidth: 25_600, mtu: 1, prefix: '192.0.2.1/32' }, t.to_hash)
    assert_equal hex(FRR), TLV.new(t.to_hash).encode
    assert_equal '192.0.2.1/32', t.prefix
    assert_equal 2560, t[:delay]
  end

  # 6.8.5.2 with 6.8.3's exterior, field by field.
  def test_ipv4_external
    t = TLV::Ipv4External.new(next_hop: '10.0.0.9', origin_router: '10.0.0.3', external_as: 65_001, admin_tag: 7,
                              external_metric: 20, external_protocol: :bgp, external_flags: [:candidate_default],
                              delay: 0xffff_ffff, bandwidth: 256, mtu: 9000, hop_count: 3, reliability: 200, load: 9,
                              internal_tag: 4, flags: %i[source_withdraw active], prefix: '0.0.0.0/0')
    want = '0103 002d 0a000009 0a000003 0000fde9 00000007 00000014 0000 09 02 ' \
           'ffffffff 00000100 002328 03 c8 09 04 05 00'
    assert_equal hex(want), t.encode
    assert_equal t.to_hash, TLV.new(t.encode).to_hash
    assert_true t.unreachable?
    assert_equal :bgp, t.to_hash[:external_protocol]
    assert_equal %i[source_withdraw active], t.to_hash[:flags]
  end

  # 6.8.6.1: a 16-octet next hop, and 6.8.4's nine octets for a /64.
  def test_ipv6_internal
    t = TLV::Ipv6Internal.new(delay: 2560, bandwidth: 25_600, prefix: '2001:db8:1::/64')
    want = '0402 002e 00000000000000000000000000000000 00000a00 00006400 0005dc 00 ff 01 00 00 ' \
           '40 20010db800010000 00'
    assert_equal hex(want), t.encode
    assert_equal t, TLV.new(t.encode)
    assert_equal({ type: :ipv6_internal, delay: 2560, bandwidth: 25_600, prefix: '2001:db8:1::/64' }, t.to_hash)
  end

  def test_ipv6_external
    t = TLV::Ipv6External.new(next_hop: 'fe80::1', origin_router: '10.0.0.3', external_protocol: :static,
                              delay: 1, bandwidth: 2, prefix: '2001:db8::/32')
    assert_equal t.to_hash, TLV.new(t.encode).to_hash
    assert_equal 0x0403, t.encode.unpack1('n')
  end

  def test_several_destinations_in_one_tlv
    t = TLV::Ipv4Internal.new(delay: 1, bandwidth: 1, prefix: ['10.0.0.0/8', '192.0.2.0/24'])
    assert_equal ['10.0.0.0/8', '192.0.2.0/24'], TLV.new(t.encode).prefix
    assert_equal t, TLV.new(t.to_hash)
  end

  def test_a_route_needs_a_prefix
    assert_raise(ArgumentError) { TLV::Ipv4Internal.new(delay: 1) }
    assert_raise(ArgumentError) { TLV::Ipv4Internal.new(prefix: []) }
    assert_raise(ArgumentError) { TLV::Ipv4Internal.new(prefix: '2001:db8::/32') }
    assert_raise(ArgumentError) { TLV::Ipv4Internal.new(prefix: '10.0.0.0/8', origin_router: '1.1.1.1') }
  end

  def test_a_route_its_layout_does_not_fit
    assert_equal :layout, TLV.new(hex('0102 0010 00000000 00000a00 00006400')).reason, 'no metric'
    assert_equal :layout, TLV.new(hex(FRR).byteslice(0, 28)).reason, 'destination cut short'
    assert_equal :layout, TLV.new(hex(FRR.sub('001d', '0018')).byteslice(0, 24)).reason, 'no destination'
  end

  def test_communities
    t = TLV::Ipv4Community.new(destination: '192.0.2.0', communities: [{ type: 0x8800, value: 0x64 }, { type: 0x0003, value: 1 }])
    want = '0104 001c c0000200 0000 0010 8800 000000000064 0003 000000000001'
    assert_equal hex(want), t.encode
    assert_equal t.to_hash, TLV.new(t.encode).to_hash
    six = TLV::Ipv6Community.new(destination: '2001:db8::', reserved: 1, community_length: 99, communities: [])
    assert_equal six.to_hash, TLV.new(six.encode).to_hash
    assert_equal :layout, TLV.new(hex('0104 000d c0000200 0000 0008 88')).reason
  end

  # 6.9 with 6.9.1's header (AFI before TID) and 6.9.2's wide metric;
  # the next hop where Wireshark reads it. Our octets, field by field:
  # no peer sends these.
  def test_multiprotocol_internal
    t = TLV::MpInternal.new(afi: :ipv4, tid: 0, router_id: '10.0.0.1', priority: 1, mtu: 1500, hop_count: 1,
                            delay: 10_000_000, bandwidth: 100_000, opaque_flags: [:active],
                            extended: hex('0202 00000007'), next_hop: '10.0.0.2', prefix: '192.0.2.0/24')
    want = '0602 0032 0001 0000 0a000001 ' \
           '03 01 ff 01 0005dc 01 000000989680 0000000186a0 0000 0004 ' \
           '0202 00000007 0a000002 18 c00002'
    assert_equal hex(want), t.encode
    assert_equal t.to_hash, TLV.new(t.encode).to_hash
    assert_equal 3, t.offset
  end

  # 6.9.4's exterior: no administrative tag, 16 octets.
  def test_multiprotocol_external_ipv6
    t = TLV::MpExternal.new(afi: :ipv6, router_id: '10.0.0.3', delay: 0xffff_ffff_ffff, bandwidth: 0xffff_ffff_ffff,
                            origin_router: '10.0.0.3', external_as: 1, external_metric: 2, external_protocol: :ospf,
                            prefix: '2001:db8::/48')
    want = '0603 004c 0002 0000 0a000003 00 00 ff 01 0005dc 00 ffffffffffff ffffffffffff 0000 0000 ' \
           '00000000000000000000000000000000 0a000003 00000001 00000002 0000 06 00 30 20010db80000 00'
    assert_equal hex(want), t.encode
    assert_true t.unreachable?
    assert_equal t.to_hash, TLV.new(t.encode).to_hash
  end

  def test_multiprotocol_that_lies_and_that_does_not_fit
    t = TLV::MpInternal.new(offset: 9, delay: 1, bandwidth: 1, prefix: '10.0.0.0/8')
    assert_equal 9, t.encode.getbyte(12)
    assert_equal :layout, TLV.new(t.encode).reason, 'Offset past the TLV'
    assert_equal :family, TLV.new(hex('0602 000c 4001 0000 0a000001')).reason
    assert_raise(ArgumentError) { TLV::MpInternal.new(afi: 16_384, prefix: '10.0.0.0/8') }
  end

  def test_to_s
    assert_equal 'IP Internal routes TLV (0x0102), length: 29, prefix: 192.0.2.1/32, nexthop: 0.0.0.0, delay 2560, bandwidth 25600, mtu 1, hop 0, reliability 255, load 1',
                 TLV.new(hex(FRR)).to_s
  end

  # Worked out, a route TLV's Length, the Community Length and the
  # multiprotocol Offset must fit, or encode raises; given, they go as
  # given. An Offset counts 16-bit words, so odd extended octets have
  # none to work out.
  def test_lengths_worked_out_must_fit
    prefixes = Array.new(13_200) { |i| "10.#{i / 256}.#{i % 256}.1/32" }
    assert_raise_message(/Length would be/) { TLV::Ipv4Internal.new(prefix: prefixes).encode }
    assert_raise_message(/Community Length would be/) do
      TLV::Ipv4Community.new(destination: '10.0.0.0', communities: Array.new(8192) { { type: 1, value: 0 } }).encode
    end
    mp = { type: :mp_internal, prefix: '10.1.0.0/16' }
    assert_raise_message(/Offset would be 256/) { TLV.new(mp.merge(extended: "\x00".b * 512)).encode }
    assert_raise_message(/odd/) { TLV.new(mp.merge(extended: "\x00".b * 3)).encode }
    assert_equal 5, TLV.new(mp.merge(extended: "\x00".b * 3, offset: 5)).to_hash[:offset]
    most = TLV.new(mp.merge(extended: "\xab".b * 510))
    assert_equal 255, most.offset
    assert_equal "\xab".b * 510, TLV.new(most.encode).extended, 'read back whole'
  end
end
