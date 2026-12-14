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

class Generic_Test < Test::Unit::TestCase
  include EIGRP

  def hex(s) = [s.delete(' ')].pack('H*')

  # 6.7.1, as FRR's eigrpd 10.7.1 sends it.
  def test_parameter
    t = TLV::Parameter.new
    assert_equal hex('0001 000c 01 00 01 00 00 00 000f'), t.encode
    assert_equal({ type: :parameter, k: [1, 0, 1, 0, 0, 0], hold_time: 15 }, t.to_hash)
    assert_equal 'General Parameters TLV (0x0001), length: 12, holdtime: 15s, k1 1, k2 0, k3 1, k4 0, k5 0, k6 0', t.to_s
    assert_raise(ArgumentError) { TLV::Parameter.new(k: [1, 0, 1]) }
    assert_raise(ArgumentError) { TLV::Parameter.new(k: [256, 0, 1, 0, 0, 0]) }
  end

  def test_goodbye
    assert_true TLV::Parameter.new(k: [255, 255, 255, 255, 255, 0]).goodbye?, '6.7.7: all but K6'
    assert_true TLV::Parameter.new(k: [255] * 6).goodbye?, 'as FRR sends it'
    assert_false TLV::Parameter.new(k: [255, 255, 255, 255, 0, 0]).goodbye?
  end

  # FRR's eigrpd 10.7.1, test/fixtures/frr-md5.pcap.
  def test_authentication_md5_as_frr_sends_it
    octets = hex('0002 0028 0002 0010 00000001 00000000 0000000000000000 80a7f05ac0f1cd3d8c0ebef494524da0')
    t = TLV.new(octets)
    assert_instance_of TLV::Authentication, t
    assert_equal({ type: :authentication, auth_type: :md5, key_id: 1, digest: hex('80a7f05ac0f1cd3d8c0ebef494524da0') }, t.to_hash)
    assert_equal octets, TLV.new(t.to_hash).encode
  end

  # test/fixtures/frr-hmac-sha-256.pcap: FRR sends key ID 0 there.
  def test_authentication_hmac_sha_256_as_frr_sends_it
    digest = hex('28a8ba91c0dc7003c6d6092aa59b3cf4539e7b01161b1e84ef20210a665c01f2')
    t = TLV::Authentication.new(auth_type: :hmac_sha_256, digest: digest)
    assert_equal hex('0002 0038 0003 0020 00000000 00000000 0000000000000000') + digest, t.encode
    assert_equal 'Authentication TLV (0x0002), length: 56, hmac_sha_256, key 0, sequence 0', t.to_s
  end

  def test_authentication_fields_that_lie
    t = TLV::Authentication.new(auth_type: 9, auth_length: 3, key_sequence: 7, pad: 'xxxxxxxx'.b, digest: 'abc'.b)
    assert_equal t.to_hash, TLV.new(t.encode).to_hash
    assert_equal 9, t.auth_type
    assert_equal :layout, TLV.new(hex('0002 0008 0002 0010')).reason
  end

  def test_sequence
    t = TLV::Sequence.new(addresses: ['10.88.0.12', 'fe80::1', { octets: hex('00112233445566778899') }])
    assert_equal hex('0003 0025 04 0a58000c 10 fe800000000000000000000000000001 0a 00112233445566778899'), t.encode
    assert_equal t.to_hash, TLV.new(t.encode).to_hash
    assert_equal :layout, TLV.new(hex('0003 0007 04 0a58')).reason
    assert_equal({ type: :sequence, addresses: [] }, TLV.new(hex('0003 0004')).to_hash)
  end

  # Erratum 5030: 8 octets, not the figure's 12.
  def test_software_version
    t = TLV::SoftwareVersion.new(vendor_major: 10, vendor_minor: 7)
    assert_equal hex('0004 0008 0a07 0102'), t.encode
    assert_equal 'Software Version TLV (0x0004), length: 8, IOS version: 10.7, EIGRP version 1.2', t.to_s
    assert_equal :layout, TLV.new(hex('0004 000c 0a07 0102 0000 0000')).reason
  end

  def test_multicast_sequence
    t = TLV::MulticastSequence.new(sequence: 0x01020304)
    assert_equal hex('0005 0008 01020304'), t.encode
    assert_equal t, TLV.new(t.encode)
    assert_equal :layout, TLV.new(hex('0005 0006 0102')).reason
  end

  def test_tid_list
    t = TLV::TidList.new(tids: [0, 7])
    assert_equal hex('0008 000c 0000 0004 0000 0007'), t.encode
    assert_equal t.to_hash, TLV.new(t.encode).to_hash
    lie = TLV::TidList.new(flags: 1, tid_length: 9, tids: [1])
    assert_equal lie.to_hash, TLV.new(lie.encode).to_hash
    assert_equal :layout, TLV.new(hex('0008 0007 000000')).reason
  end

  # The lengths inside a TLV, worked out, must fit their fields, or
  # encode raises; given, they are sent as given.
  def test_inner_lengths_worked_out_must_fit
    {
      'Auth Length' => -> { TLV::Authentication.new(auth_type: 2, digest: "\x00".b * 65_536).encode },
      'TID Length' => -> { TLV::TidList.new(tids: Array.new(32_768, 1)).encode },
      'Address Length' => -> { TLV::Sequence.new(addresses: [{ octets: "\x01".b * 256 }]).encode }
    }.each { |name, call| assert_raise_message(/#{name} would be/) { call.() } }
    assert_equal 255, TLV::Sequence.new(addresses: [{ octets: "\x01".b * 255 }]).encode.getbyte(4)
    assert_equal 99, TLV::Authentication.new(auth_type: 2, auth_length: 99, digest: "\x00".b * 65_536).to_hash[:auth_length]
    assert_equal 3, TLV::TidList.new(tid_length: 3, tids: [1, 2, 3, 4]).encode.unpack1('@6n')
  end
end
