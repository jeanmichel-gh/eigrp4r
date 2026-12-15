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
require 'eigrp/packet'
require_relative '../support/pcap'

class Packet_Test < Test::Unit::TestCase
  include EIGRP

  FIXTURES = %w[frr-plain frr-md5 frr-hmac-sha-256].to_h { [_1, Pcap.eigrp("test/fixtures/#{_1}.pcap")] }

  def hex(s) = [s.delete(' ')].pack('H*')

  # FRR's eigrpd 10.7.1, test/fixtures/frr-plain.pcap: a multicast HELLO.
  HELLO = '0205 f065 00000000 00000000 00000000 0000 0064 0001000c 01000100 0000000f 00040008 0a070102'

  def test_four_ways_in
    hello = Packet.new(opcode: :hello, as: 100, tlvs: [{ type: :parameter }, { type: :software_version, vendor_major: 10, vendor_minor: 7 }])
    assert_equal hex(HELLO), hello.encode
    assert_equal hello, Packet.new(hello.to_hash)
    assert_equal hello, Packet.new(hex(HELLO))
    assert_equal hello, Packet.new(hello)
  end

  def test_every_captured_packet_comes_back_octet_for_octet
    FIXTURES.each do |name, packets|
      assert_operator packets.size, :>=, 10, name
      packets.each do |x|
        pk = Packet.new(x.payload)
        assert_equal x.payload, pk.encode, name
        assert_true pk.checksum_ok?, name
        assert_equal pk, Packet.new(pk.to_hash), name
        assert_empty pk.trailer, name
        assert_true(pk.tlvs.none? { _1.is_a?(TLV::Unknown) }, name)
      end
    end
  end

  # What FRR's eigrpd 10.7.1 sent, read field by field.
  def test_frrs_init_update_and_its_acknowledgment
    init, answer = FIXTURES['frr-plain'].map { Packet.new(_1.payload) }.select(&:init?).first(2)
    assert_equal({ opcode: :update, flags: [:init], sequence: 1, as: 100 }, init.to_hash)
    assert_equal({ opcode: :update, flags: [:init], sequence: 1, ack: 1, as: 100 }, answer.to_hash)
  end

  def test_frrs_update_with_a_route
    pk = FIXTURES['frr-plain'].map { Packet.new(_1.payload) }.find { _1.opcode == :update && !_1.tlvs.empty? }
    assert_equal({ type: :ipv4_internal, delay: 2560, bandwidth: 25_600, mtu: 1, prefix: '192.0.2.1/32' }, pk.tlvs[0].to_hash)
  end

  def test_an_ack_is_a_hello_with_an_acknowledgment
    acks, hellos = FIXTURES['frr-plain'].map { Packet.new(_1.payload) }.select { _1.opcode == :hello }.partition(&:ack?)
    assert_false acks.empty?
    assert_false hellos.empty?
    assert_true(acks.all? { _1.ack != 0 })
    assert_false Packet.new(opcode: :update, ack: 5, as: 1).ack?
  end

  # FRR's eigrpd says goodbye with K1 to K6 at 255 (6.7.7's note), here
  # after "clear ip eigrp neighbors".
  def test_goodbye
    bye = FIXTURES['frr-md5'].map { Packet.new(_1.payload) }.find(&:goodbye?)
    assert_equal [255] * 6, bye.tlv(:parameter).k
    assert_false Packet.new(hex(HELLO)).goodbye?
    assert_false Packet.new(opcode: :hello, as: 1).goodbye?, 'no Parameters TLV'
  end

  def test_the_checksum_is_worked_out_unless_given
    pk = Packet.new(opcode: :update, as: 100, checksum: 0xdead)
    assert_equal 0xdead, pk.checksum
    assert_equal 0xdead, pk.encode.byteslice(2, 2).unpack1('n')
    assert_false pk.checksum_ok?
    assert_equal 0xdead, Packet.new(pk.encode).to_hash[:checksum]
    assert_nil Packet.new(opcode: :update, as: 100).to_hash[:checksum]
  end

  def test_building_is_never_validated
    pk = Packet.new(version: 9, opcode: 99, flags: 0xffff_ffff, sequence: 0xffff_ffff, ack: 7, vrid: 0x7fff, as: 0)
    assert_equal pk.to_hash, Packet.new(pk.encode).to_hash
    assert_equal 0xffff_ffff, pk.to_hash[:flags], 'bits with no name give the number'
    assert_raise(ArgumentError) { Packet.new(opcode: :hello, as: 65_536) }
    assert_raise(ArgumentError) { Packet.new(opcode: :hullo, as: 1) }
    assert_raise(ArgumentError) { Packet.new(opcode: :hello, colour: 1) }
  end

  def test_opcodes_and_flags_by_name
    pk = Packet.new(opcode: :sia_reply, flags: %i[init cr rs eot], as: 1)
    assert_equal 11, pk.encode.getbyte(1)
    assert_equal 0x0f, pk.encode.byteslice(4, 4).unpack1('N')
    assert_equal %i[init cr rs eot], pk.flags
    assert_equal [true, true, true, true], [pk.init?, pk.cr?, pk.rs?, pk.eot?]
    assert_equal({ opcode: 7, as: 1 }, Packet.new(opcode: 7, as: 1).to_hash, 'a reserved opcode stays a number')
  end

  # 6.6: a TLV whose Length is under 4 or runs past the packet, and what
  # follows it, are kept as the trailer, and sent back.
  def test_a_malformed_tlv_is_kept_as_the_trailer
    good = Packet.new(hex(HELLO))
    past = good.encode + hex('0001 0010 0100')
    short = good.encode + hex('0001 0002 0100 0100')
    tail = good.encode + hex('00')
    [past, short, tail].each do |octets|
      pk = Packet.new(octets)
      assert_equal 2, pk.tlvs.size
      assert_equal octets, pk.encode
      assert_equal octets.byteslice(good.encode.bytesize..), pk.trailer
      assert_equal pk, Packet.new(pk.to_hash)
    end
  end

  def test_a_packet_shorter_than_its_header_is_refused
    assert_raise(ArgumentError) { Packet.new(hex(HELLO).byteslice(0, 19)) }
  end

  def test_to_s_is_tcpdumps
    assert_equal 'EIGRP v2, opcode: Hello (5), chksum: 0xf065, Flags: [none], seq: 0x00000000, ack: 0x00000000, VRID: 0, AS: 100, length: 20',
                 Packet.new(hex(HELLO)).to_s
    assert_equal 'EIGRP v2, opcode: SIA-Query (10), chksum: 0xfdeb, Flags: [Init, End-of-Table], seq: 0x00000000, ack: 0x00000000, VRID: 0, AS: 1, length: 0',
                 Packet.new(opcode: :sia_query, flags: %i[init eot], as: 1).to_s
  end

  def test_tlv_finds_the_first_of_a_type
    pk = Packet.new(hex(HELLO))
    assert_equal 15, pk.tlv(:parameter).hold_time
    assert_nil pk.tlv(:sequence)
  end

  def test_a_tlv_may_be_given_as_an_object
    p = TLV::Parameter.new(hold_time: 9)
    assert_equal p, Packet.new(opcode: :hello, as: 1, tlvs: [p]).tlvs[0]
  end
end
