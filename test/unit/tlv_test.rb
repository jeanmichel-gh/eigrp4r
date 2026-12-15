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
require_relative 'to_hash_catalog'
require 'eigrp/tlv'

class TLV_Test < Test::Unit::TestCase
  include EIGRP

  def hex(s) = [s.delete(' ')].pack('H*')

  def test_the_registry_finds_each_class_by_type
    assert_instance_of TLV::Parameter, TLV.new(hex('0001 000c 01000100 0000 000f'))
    assert_instance_of TLV::Parameter, TLV.new(type: :parameter)
    assert_instance_of TLV::Parameter, TLV.new(type: 1)
    assert_instance_of TLV::Ipv4Internal, TLV.new(type: :ipv4_internal, prefix: '10.0.0.0/8')
    assert_equal :ipv6_external, TLV.name(0x0403)
    assert_equal 0x1234, TLV.name(0x1234)
  end

  # 6.6: "Fields that are tagged and not recognized can be skipped over."
  # They are kept, and go out the same.
  def test_an_unknown_type_is_kept_with_its_octets
    octets = hex('0999 0007 abcdef')
    t = TLV.new(octets)
    assert_instance_of TLV::Unknown, t
    assert_equal({ type: 0x0999, value: hex('abcdef') }, t.to_hash)
    assert_equal octets, t.encode
    assert_equal t, TLV.new(t.to_hash)
    assert_nil t.reason
  end

  # The types RFC 7868 names without a layout are kept by name.
  def test_named_types_with_no_class
    %i[peer_information peer_termination mp_request].each do |name|
      t = TLV.new(type: name, value: hex('0a000001'))
      assert_equal({ type: name, value: hex('0a000001') }, t.to_hash)
      assert_equal t, TLV.new(t.encode)
    end
  end

  def test_a_value_its_class_cannot_read_is_kept_with_its_reason
    t = TLV.new(hex('0001 000a 0100 0100 0000'))
    assert_instance_of TLV::Unknown, t
    assert_equal :layout, t.reason
    assert_equal :parameter, t.name
    assert_equal hex('0001 000a 0100 0100 0000'), t.encode
    assert_equal :family, TLV.new(hex('0602 000c 4001 0000 0a000001')).reason
  end

  def test_a_length_that_lies_is_kept
    t = TLV::Parameter.new(hold_time: 15, length: 99)
    assert_equal 99, t.length
    assert_equal 99, t.encode.unpack('nn')[1]
    assert_equal 12, t.encode.bytesize
    assert_equal 99, TLV.new(t.encode).to_hash[:length]
  end

  def test_four_ways_in
    t = TLV::Parameter.new(hold_time: 9)
    assert_equal t, TLV::Parameter.new(t.to_hash)
    assert_equal t, TLV::Parameter.new(t.encode)
    assert_equal t, TLV::Parameter.new(t)
    assert_raise(ArgumentError) { TLV::Parameter.new(TLV::MulticastSequence.new.encode) }
    assert_raise(ArgumentError) { TLV::Parameter.new(type: :sequence) }
    assert_raise(ArgumentError) { TLV::Parameter.new(colour: 1) }
    assert_raise(ArgumentError) { TLV.new(type: :no_such) }
  end

  # A Length the codec works out must fit its 16 bits, or encode raises;
  # one given is sent as given (ldp4r's rule).
  def test_a_length_worked_out_must_fit
    assert_equal 0xffff, TLV.new(type: 0x0999, value: "\x00".b * 65_531).encode.unpack1('@2n')
    e = assert_raise(ArgumentError) { TLV.new(type: 0x0999, value: "\x00".b * 65_532).encode }
    assert_match(/Length would be 65536/, e.message)
    assert_equal 3, TLV.new(type: 0x0999, value: "\x00".b * 65_532, length: 3).encode.unpack1('@2n')
    assert_raise(ArgumentError) { TLV::Sequence.new(addresses: Array.new(13_107) { '10.0.0.1' }).encode }
  end

  # ldp4r's rule: a TLV read alone, or copied, keeps every octet it is
  # given, past its own Length too, and writes them back; to_hash carries
  # them as its trailer. Every TLV class of the catalog, by its own
  # constructor and by TLV.new.
  def test_read_alone_a_tlv_keeps_the_octets_past_its_length
    ToHashCatalog::ENTRIES.each do |klass, input|
      next unless klass < TLV::Base

      wire = TLV.new(input).encode
      # A Length that lies past the octets claims what follows as value.
      next if TLV.new(input).length > wire.bytesize

      ["\xab\xcd".b, "\x00\x00".b].each do |extra|
        [klass, TLV].each do |maker|
          given = wire + extra
          t = maker.new(given)
          name = "#{klass} +#{extra.unpack1('H*')} by #{maker}"
          assert_instance_of klass, t, name
          assert_equal TLV.new(input).trailer + extra, t.trailer, name
          assert_equal given, t.encode, name
          assert_equal given, maker.new(t).encode, "#{name}, copied"
          assert_equal given, maker.new(t.to_hash).encode, "#{name}, from to_hash"
          assert_equal TLV.new(input).to_hash.except(:trailer), t.to_hash.except(:trailer), name
        end
      end
    end
  end

  # A packet hands each TLV only the octets its Length gives it, so a
  # TLV in a packet has no trailer.
  def test_in_a_packet_a_tlv_has_no_trailer
    hello = Packet.new(opcode: :hello, as: 100, tlvs: [{ type: :parameter }, { type: :software_version }])
    assert(Packet.new(hello.encode).tlvs.all? { _1.trailer.empty? })
  end
end
