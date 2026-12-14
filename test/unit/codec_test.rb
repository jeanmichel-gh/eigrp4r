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
require 'eigrp/codec'

class Codec_Test < Test::Unit::TestCase
  include EIGRP

  def hex(s) = [s.delete(' ')].pack('H*')

  # RFC 7868 6.8.4: IPv4 takes ((Bit Count - 1) / 8) + 1 octets, and the
  # default network none.
  def test_ipv4_destination_sizes
    assert_equal [0, 1, 1, 2, 3, 4, 4], [0, 1, 8, 9, 24, 25, 32].map { Codec.destination_size(_1, 4) }
  end

  # 6.8.4: IPv6 takes (Bit Count == 128) ? 16 : ((x / 8) + 1), so a
  # multiple of 8 under 128 takes one octet more than it needs.
  def test_ipv6_destination_sizes
    assert_equal [1, 9, 8, 16, 16], [0, 64, 63, 127, 128].map { Codec.destination_size(_1, 6) }
  end

  def test_destinations_as_frr_sends_them
    assert_equal hex('20 c0000201'), Codec.encode_destination('192.0.2.1/32', 4)
    assert_equal ['192.0.2.1/32'], Codec.decode_destinations(hex('20 c0000201'), 4)
  end

  def test_the_default_network_has_no_address
    assert_equal hex('00'), Codec.encode_destination('0.0.0.0/0', 4)
    assert_equal ['0.0.0.0/0'], Codec.decode_destinations(hex('00'), 4)
  end

  def test_an_ipv6_slash_64_takes_nine_octets
    octets = Codec.encode_destination('2001:db8:1:2::/64', 6)
    assert_equal hex('40 20010db8 00010002 00'), octets
    assert_equal ['2001:db8:1:2::/64'], Codec.decode_destinations(octets, 6)
  end

  def test_several_destinations_and_a_bad_one
    two = Codec.encode_destination('10.0.0.0/8', 4) + Codec.encode_destination('192.0.2.0/24', 4)
    assert_equal ['10.0.0.0/8', '192.0.2.0/24'], Codec.decode_destinations(two, 4)
    assert_nil Codec.decode_destinations(hex('21 c0000201 00'), 4), 'a bit count past 32'
    assert_nil Codec.decode_destinations(hex('20 c00002'), 4), 'cut short'
    assert_nil Codec.decode_destinations(''.b, 4), 'none at all'
  end

  def test_bits_past_the_prefix_go_out_as_zeros_and_come_back_as_they_came
    assert_equal hex('18 c00002'), Codec.encode_destination('192.0.2.7/24', 4)
    assert_equal ['192.0.3.0/23'], Codec.decode_destinations(hex('17 c00003'), 4)
  end

  # 6.5: "the standard ones' complement of the ones' complement sum"; a
  # HELLO FRR's eigrpd sent, with its checksum field zeroed.
  def test_checksum
    hello = hex('0205 0000 00000000 00000000 00000000 0000 0064 0001000c 01000100 0000000f 00040008 0a070102')
    assert_equal 0xf065, Codec.checksum(hello)
    assert_equal 0xffff, Codec.checksum("\0\0".b)
    assert_equal Codec.checksum("\x12\x34\x56\x00".b), Codec.checksum("\x12\x34\x56".b), 'an odd octet is padded'
  end

  def test_flags_by_name_or_number
    table = { a: 1, b: 4 }
    assert_equal 5, Codec.flags_in('f', %i[a b], table, 8)
    assert_equal %i[a b], Codec.flags_out(5, table)
    assert_equal 7, Codec.flags_out(7, table), 'a bit with no name gives the number'
    assert_raise(ArgumentError) { Codec.flags_in('f', [:c], table, 8) }
  end

  def test_only_what_cannot_be_represented_is_refused
    assert_raise(ArgumentError) { Codec.int('x', 256, 8) }
    assert_raise(ArgumentError) { Codec.int('x', -1, 8) }
    assert_raise(ArgumentError) { Codec.address_octets('a', '::1', 4) }
    assert_raise(ArgumentError) { Codec.encode_destination('nonsense/8', 4) }
  end
end
