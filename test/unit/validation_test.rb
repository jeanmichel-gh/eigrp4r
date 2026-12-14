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
require 'eigrp/validation'
require_relative '../support/pcap'

class Validation_Test < Test::Unit::TestCase
  include EIGRP

  def hex(s) = [s.delete(' ')].pack('H*')

  K = [1, 0, 1, 0, 0, 0].freeze

  def hello(**fields) = Packet.new({ opcode: :hello, as: 100, tlvs: [{ type: :parameter }] }.merge(fields))
  def update(**fields) = Packet.new({ opcode: :update, as: 100, sequence: 5 }.merge(fields))
  def names(packet, **context) = Validation.check(packet, **context).map(&:name)

  # Every packet FRR's eigrpd 10.7.1 sent, with our AS, K-values and no
  # authentication; but for one: FRR's multicast UPDATE carries a
  # non-zero acknowledgment, which 5.2 forbids.
  def test_frrs_packets_have_no_finding_but_one
    found = Pcap.eigrp('test/fixtures/frr-plain.pcap').flat_map do |x|
      names(x.payload, as: 100, k: K, auth: false, multicast: x.destination == '224.0.0.10')
    end
    assert_equal [:ack_on_multicast], found.uniq
  end

  # 6.5: one counter per sender, for all its neighbors, so a neighbor sees
  # gaps: in this capture 10.88.0.13 sends 10.88.0.12 sequence 1, then 3,
  # and FRR takes 3 and acknowledges it. Each receiver's last sequence and
  # packet are kept here as a receiver keeps them; none of FRR's packets
  # is out of order. Some numbers come twice: the same UPDATE again, a
  # duplicate, or another packet, a number used again; 10.88.0.12 sends
  # 10.88.0.11 its End-of-Table and then a multicast UPDATE, both as 2.
  def test_frrs_sequence_numbers_have_gaps_and_are_in_order
    routers = %w[10.88.0.11 10.88.0.12 10.88.0.13]
    last = {}
    found = []
    reused = []
    Pcap.eigrp('test/fixtures/frr-plain.pcap').each do |x|
      pk = Packet.new(x.payload)
      next if pk.sequence.zero?

      receivers = x.destination == '224.0.0.10' ? routers - [x.source] : [x.destination]
      receivers.each do |r|
        l = last[[x.source, r]]
        n = names(pk, last_sequence: l&.sequence, last_packet: l)
        found.concat(n)
        reused << [x.source, r, pk.sequence, l.flags, x.destination] if n.include?(:sequence_reused) && !pk.init?
        last[[x.source, r]] = pk
      end
    end
    assert_not_include found, :out_of_order
    assert_include found, :duplicate, 'FRR multicasts again an UPDATE it had sent by unicast'
    assert_equal [['10.88.0.12', '10.88.0.11', 2, [:eot], '224.0.0.10']], reused
  end

  # FRR's eigrpd 10.7.1 signs its HELLOs. With HMAC-SHA-256 it sends its
  # UPDATEs with no authentication TLV at all, which 6.7.2 has us
  # discard: recorded here for step 7, which confirms authentication on
  # the wire. With MD5 the two FRR routers formed no neighbor in 30 s,
  # so that capture holds HELLOs only.
  def test_frrs_authenticated_packets
    { 'frr-md5' => :md5, 'frr-hmac-sha-256' => :hmac_sha_256 }.each do |file, type|
      packets = Pcap.eigrp("test/fixtures/#{file}.pcap").map { Packet.new(_1.payload) }
      hellos, others = packets.partition { _1.opcode == :hello }
      hellos.each { assert_empty names(_1, as: 100, k: K, auth: { type: type }), file }
      others.each { assert_equal [:auth_mismatch], names(_1, as: 100, auth: { type: type }), file }
    end
    assert_equal 4, Pcap.eigrp('test/fixtures/frr-hmac-sha-256.pcap').count { Packet.new(_1.payload).opcode == :update }
  end

  def test_an_ordinary_packet_has_no_finding
    assert_empty names(hello, as: 100, k: K, auth: false, multicast: true, source: '10.0.0.1')
    assert_equal :accept, Validation.decide(hello, as: 100)
  end

  def test_truncated
    f = Validation.check(hello.encode.byteslice(0, 19))
    assert_equal [:truncated], f.map(&:name)
    assert_equal :discard, f[0].action
    assert_match(/RFC 7868 6\.5/, f[0].reason)
  end

  def test_bad_checksum
    assert_equal [:bad_checksum], names(hello(checksum: 0x1234))
    bad = hello.encode
    bad.setbyte(30, 9)
    assert_equal [:bad_checksum], names(bad), 'one octet changed'
  end

  def test_bad_version
    assert_equal [:bad_version], names(hello(version: 1))
  end

  def test_unknown_vrid
    assert_equal [:unknown_vrid], names(hello(vrid: 0x8000))
    assert_empty names(hello(vrid: 0x8000), vrids: [0, 0x8000])
  end

  def test_as_mismatch
    assert_equal [:as_mismatch], names(hello(as: 7), as: 100)
    assert_empty names(hello(as: 7)), 'not checked without our AS'
    assert_equal :ignore, Validation.decide(hello(as: 7), as: 100)
  end

  def test_bad_tlv_length_past_the_end_or_under_four
    past = hello.encode + hex('0001 0010 0100')
    assert_equal [:bad_checksum, :bad_tlv_length], names(past)
    assert_equal [:bad_tlv_length], names(Packet.new(opcode: :hello, as: 100, trailer: hex('0001 0002')))
  end

  def test_bad_tlv_length_for_its_layout
    short = Packet.new(opcode: :hello, as: 100, tlvs: [{ type: :parameter, value: hex('0100 0100 0000') }])
    assert_equal [:bad_tlv_length], names(short)
    route = Packet.new(opcode: :update, as: 100, tlvs: [{ type: :ipv4_internal, value: hex('00000000 00000a00') }])
    assert_equal [:bad_tlv_length], names(route)
    assert_equal :discard, Validation.decide(route)
  end

  def test_unknown_tlvs_and_unread_layouts_the_rfc_does_not_give_are_no_finding
    pk = Packet.new(opcode: :hello, as: 100, tlvs: [{ type: 0x0999, value: 'x'.b }, { type: :peer_termination, value: 'y'.b },
                                                     { type: :authentication, value: 'z'.b }])
    assert_empty names(pk)
  end

  def test_auth_mismatch
    md5 = { type: :authentication, auth_type: :md5, key_id: 1, digest: "\0".b * 16 }
    signed = hello(tlvs: [md5, { type: :parameter }])
    assert_equal [:auth_mismatch], names(signed, auth: false)
    assert_equal [:auth_mismatch], names(hello, auth: { type: :md5 })
    assert_equal [:auth_mismatch], names(signed, auth: { type: :hmac_sha_256 })
    assert_empty names(signed, auth: { type: :md5 })
    assert_empty names(signed), 'not checked without auth'
  end

  def test_source_not_link_local
    assert_equal [:source_not_link_local], names(hello, source: '2001:db8::1')
    assert_empty names(hello, source: 'fe80::1')
    assert_empty names(hello, source: '10.0.0.1'), 'IPv4'
    assert_empty names(update, source: '2001:db8::1'), 'a HELLO only'
  end

  def test_k_value_mismatch
    other = hello(tlvs: [{ type: :parameter, k: [1, 1, 1, 0, 0, 0] }])
    assert_equal [:k_value_mismatch], names(other, k: K)
    assert_equal :no_adjacency, Validation.decide(other, k: K)
    assert_empty names(hello, k: K)
    assert_empty names(hello(tlvs: [{ type: :parameter, k: [255] * 6 }]), k: K), 'a goodbye (6.7.7)'
    assert_empty names(hello(tlvs: []), k: K), 'no Parameters TLV'
  end

  def test_ack_on_multicast
    assert_equal [:ack_on_multicast], names(update(ack: 2), multicast: true)
    assert_empty names(update(ack: 2), multicast: false)
    assert_equal :accept, Validation.decide(update(ack: 2), multicast: true), 'recorded under :rfc'
  end

  def test_duplicate
    assert_equal [:duplicate], names(update(sequence: 5), last_sequence: 5)
    assert_equal :discard_and_ack, Validation.decide(update(sequence: 5), last_sequence: 5)
    # The same packet again, by unicast without the CR-Flag and with an
    # acknowledgment: still a retransmission (Figure 8).
    again = Packet.new(update(sequence: 5, flags: [:cr]))
    assert_equal [:duplicate], names(update(sequence: 5, ack: 3), last_sequence: 5, last_packet: again)
  end

  # 6.5: one number, one packet. FRR's eigrpd sends a different packet
  # under a number it used before (docs/interop.md): taken, and
  # recorded; :strict discards it as a duplicate.
  def test_sequence_reused
    route = { type: :ipv4_internal, next_hop: '0.0.0.0', delay: 2560, bandwidth: 2560, mtu: 1500, prefix: '10.9.0.0/16' }
    last = Packet.new(update(sequence: 5))
    reply = update(opcode: :reply, sequence: 5, tlvs: [route])
    assert_equal [:sequence_reused], names(reply, last_sequence: 5, last_packet: last)
    assert_equal [:sequence_reused], names(update(sequence: 5, tlvs: [route]), last_sequence: 5, last_packet: last),
                 'another UPDATE'
    assert_equal [:sequence_reused], names(update(sequence: 5, flags: [:eot]), last_sequence: 5, last_packet: last),
                 'other flags'
    assert_equal :accept, Validation.decide(reply, last_sequence: 5, last_packet: last)
    assert_equal :accept, Validation.decide(reply, policy: :lenient, last_sequence: 5, last_packet: last)
    assert_equal :discard_and_ack, Validation.decide(reply, policy: :strict, last_sequence: 5, last_packet: last)
  end

  def test_out_of_order
    assert_equal [:out_of_order], names(update(sequence: 4), last_sequence: 5)
    assert_equal [:out_of_order], names(update(sequence: 0xffff_fff0), last_sequence: 5), 'before a wrap'
    assert_empty names(update(sequence: 7), last_sequence: 5), '6.5: a gap is in order'
    assert_empty names(update(sequence: 6), last_sequence: 5)
    assert_equal :drop, Validation.decide(update(sequence: 4), last_sequence: 5)
  end

  # 5.2: the sequence wraps to one, never zero; zero is unreliable and
  # not in the sequence.
  def test_the_sequence_wraps_to_one
    assert_empty names(update(sequence: 1), last_sequence: 0xffff_ffff)
    assert_empty names(hello, last_sequence: 5), 'sequence 0'
  end

  # 5.3.3: an INIT UPDATE starts the count again; its repeat is still a
  # duplicate.
  def test_an_init_update_is_never_out_of_order
    assert_empty names(update(flags: [:init], sequence: 90), last_sequence: 5)
    assert_equal [:duplicate], names(update(flags: [:init], sequence: 5), last_sequence: 5)
  end

  def test_update_from_pending
    assert_equal [:update_from_pending], names(update, neighbor: :pending)
    assert_empty names(update(flags: [:init]), neighbor: :pending), 'the INIT UPDATE'
    assert_empty names(update, neighbor: :up)
    assert_equal :accept, Validation.decide(update, neighbor: :pending)
  end

  # 5.2 and 6.5: a CR-flagged packet is taken only in CR-Mode; 6.7.3:
  # a neighbor the SEQUENCE TLV lists stays out of it.
  def test_not_in_cr_mode
    assert_equal [:not_in_cr_mode], names(update(flags: [:cr]), cr_mode: false)
    assert_empty names(update(flags: [:cr]), cr_mode: true)
    assert_empty names(update, cr_mode: false), 'no CR-Flag'
    assert_empty names(update(flags: [:cr])), 'CR-Mode not given'
    assert_equal :drop, Validation.decide(update(flags: [:cr]), cr_mode: false)
  end

  def test_findings_together
    pk = hello(version: 1, as: 7, checksum: 1)
    assert_equal %i[bad_checksum bad_version as_mismatch], names(pk, as: 100)
    assert_equal :discard, Validation.decide(pk, as: 100)
  end

  def test_every_rule_has_a_test_here
    tested = self.class.public_instance_methods(false).map(&:to_s)
    Validation::RULES.each_key { |name| assert(tested.any? { _1.include?(name.to_s) }, name.to_s) }
  end

  def test_every_rule_names_its_section
    Validation::RULES.each_value { |_, section| assert_match(/\ARFC 7868 \d/, section) }
  end

  # Amendment 2: :lenient changes state as :rfc does.
  def test_lenient_policy_decides_as_rfc
    [hello(checksum: 1), update(ack: 2), update(sequence: 5)].each do |pk|
      ctx = { multicast: true, last_sequence: 5 }
      assert_equal Validation.decide(pk, **ctx), Validation.decide(pk, policy: :lenient, **ctx)
    end
  end

  # Amendment 2: :strict escalates only where the rule leaves a choice.
  def test_strict_policy_escalates_only_where_the_rfc_gives_no_action
    assert_equal :discard, Validation.decide(update(ack: 2), policy: :strict, multicast: true)
    assert_equal :accept, Validation.decide(update, policy: :strict, neighbor: :pending), 'the RFC gives the action'
    assert_equal :drop, Validation.decide(update(sequence: 4), policy: :strict, last_sequence: 5)
    assert_equal %i[ack_on_multicast sequence_reused], Validation::STRICT.keys
  end

  def test_an_unknown_policy_is_refused
    assert_raise(ArgumentError) { Validation.decide(hello, policy: :raw) }
  end
end
