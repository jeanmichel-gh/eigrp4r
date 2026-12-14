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
require 'eigrp4r'
require_relative '../to_hash_catalog'
require_relative '../../support/capture_check'

# to_capture on every object of the to_hash catalog: each field reads
# its value from its offset, and every bit of the octets has exactly one
# field (CaptureCheck), at the start of a frame and past a link header.
class ToCapture_Test < Test::Unit::TestCase
  include CaptureCheck

  def test_every_catalog_entry
    ToHashCatalog::ENTRIES.each do |klass, hash|
      obj = klass.new(hash)
      [0, 34].each do |offset|
        assert_capture_reads(obj.encode, obj.to_capture(offset), offset)
      end
    end
  end

  # A TLV whose Length lies, as eigrp4r-sim sends one: the fields
  # follow the octets, and the next TLV is where encode put it.
  def test_a_length_that_lies
    pk = EIGRP::Packet.new(opcode: :hello, as: 100, tlvs: [{ type: :multicast_sequence, sequence: 1, length: 99 },
                                                            { type: :software_version }])
    c = pk.to_capture
    assert_capture_reads(pk.encode, c)
    assert_equal [['Next Multicast Sequence TLV', 20], ['Software Version TLV', 28]],
                 c[:children].last(2).map { _1.values_at(:name, :offset) }
  end

  def test_the_kinds_the_catalog_covers
    kinds = ToHashCatalog::ENTRIES.map { |k, h| k == EIGRP::Packet ? :packet : EIGRP::TLV.name(EIGRP::TLV.new(h).type) }.uniq
    assert_empty(EIGRP::TLV::CLASSES.values.map { _1::NAME } - kinds, 'a TLV class the catalog has no entry for')
  end

  def test_the_header
    pk = EIGRP::Packet.new(opcode: :update, as: 100, sequence: 7, ack: 3, flags: %i[init eot])
    c = pk.to_capture
    assert_equal ['EIGRP', 'Update, AS 100, seq 7, ack 3'], c.values_at(:name, :show)
    h = c[:children].to_h { [_1[:name], _1[:show]] }
    assert_equal ['1 Update', 'Init, End-of-Table', '7', '3', '100'],
                 h.values_at('opcode', 'flags', 'sequence', 'acknowledgment', 'autonomous system')
    bad = EIGRP::Packet.new(opcode: :hello, as: 100, checksum: 0xdead)
    assert_match(/\A0xdead, wrong: 0x\h{4} expected\z/, bad.to_capture[:children].find { _1[:name] == 'checksum' }[:show])
  end

  def test_a_tlv
    t = EIGRP::TLV.new(type: :parameter, k: [1, 0, 1, 0, 0, 0], hold_time: 15)
    c = t.to_capture(20)
    assert_equal ['Parameter TLV', 20, 12], c.values_at(:name, :offset, :length)
    assert_equal [['type', '0x0001 parameter'], ['length', '12'], ['K1', '1'], ['hold time', '15 s']],
                 c[:children].values_at(0, 1, 2, 8).map { _1.values_at(:name, :show) }
    bye = EIGRP::TLV.new(type: :parameter, k: [255] * 6, hold_time: 15).to_capture
    assert_equal '15 s, goodbye', bye[:children].last[:show]
    lie = EIGRP::TLV.new(type: :multicast_sequence, sequence: 1, length: 99).to_capture
    assert_equal '99, the value has 4 octets', lie[:children][1][:show]
    unk = EIGRP::TLV.new(type: 0x0999, value: "\xab".b).to_capture
    assert_equal ['TLV 0x0999', '0x0999'], [unk[:name], unk[:children][0][:show]]
  end

  def test_a_route
    t = EIGRP::TLV.new(type: :ipv4_external, delay: 2560, bandwidth: 25_600, origin_router: '1.1.1.1',
                       external_protocol: :static, flags: [:candidate_default], prefix: %w[10.8.0.0/16 10.9.1.0/24])
    kids = t.to_capture[:children]
    shows = kids.to_h { [_1[:name], _1[:show]] }
    assert_equal ['IPv4 External Route TLV', '1.1.1.1', 'static', 'candidate_default', '2560'],
                 [t.to_capture[:name], *shows.values_at('origin router', 'external protocol', 'flags', 'delay')]
    dests = kids.select { _1[:name] == 'destination' }
    assert_equal [['10.8.0.0/16', 3], ['10.9.1.0/24', 4]], dests.map { _1.values_at(:show, :length) }
  end
end
