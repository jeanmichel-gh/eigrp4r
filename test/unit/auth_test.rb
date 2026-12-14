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
require_relative '../support/pcap'

# EIGRP::Auth: FRR's digests (eigrp/auth.rb), held to every packet FRR's
# eigrpd signed on the wire, with the key "secret": 10.7.1 between two
# FRR routers (frr-md5, frr-hmac-sha-256) and up with an unsigned peer
# (frr-md5-up), and 10.5.1 up with an unsigned peer
# (frr-10.5.1-md5-up, frr-10.5.1-hmac-sha-256). docs/authentication.md.
class Auth_Test < Test::Unit::TestCase
  include EIGRP

  def auth(type, key = 'secret', **o) = Auth.new(type: type, key: key, **o)

  def signed(file)
    Pcap.eigrp("test/fixtures/#{file}.pcap").select { Packet.new(_1.payload).tlvs.first.is_a?(TLV::Authentication) }
  end

  def kind(pk) = pk.opcode == :hello ? (pk.ack? ? :ack : :hello) : (pk.init? ? :init : pk.opcode)

  # Every packet FRR signed checks with its key, and signing it again
  # gives FRR's octets back.
  def test_every_packet_frr_signed
    { 'frr-md5' => [:md5, %i[hello]], 'frr-md5-up' => [:md5, %i[ack hello init update]],
      'frr-10.5.1-md5-up' => [:md5, %i[ack hello init update]],
      'frr-hmac-sha-256' => [:hmac_sha_256, %i[ack hello]] }.each do |file, (type, kinds)|
      packets = signed(file)
      assert_equal kinds, packets.map { kind(Packet.new(_1.payload)) }.uniq.sort, file
      packets.each do |r|
        assert_nil auth(type).check(r.payload, source: r.source), "#{file}: #{kind(Packet.new(r.payload))}"
        assert_equal r.payload.b, auth(type).sign(Packet.new(r.payload), source: r.source).encode, file
      end
    end
  end

  # With another key, every one fails but an MD5 INIT: FRR hashes no key
  # into it.
  def test_another_key
    %w[frr-md5 frr-md5-up frr-10.5.1-md5-up frr-hmac-sha-256].each do |file|
      type = file.include?('hmac') ? :hmac_sha_256 : :md5
      signed(file).each do |r|
        why = auth(type, 'wrong').check(r.payload, source: r.source)
        if kind(Packet.new(r.payload)) == :init
          assert_nil why, "#{file}: an INIT checks with any key"
        else
          assert_match(/digest does not check/, why, file)
        end
      end
    end
  end

  # FRR 10.5.1's HMAC-SHA-256 digest is over the packet's first two
  # octets, keyed with a pointer's octets (eigrp_packet.c in 10.5.1):
  # none of its HELLOs checks. 10.7.1 fixed both.
  def test_frr_10_5_1_hmac_sha_256_does_not_check
    packets = signed('frr-10.5.1-hmac-sha-256')
    assert_operator packets.size, :>, 5
    packets.each { assert_match(/does not check/, auth(:hmac_sha_256).check(_1.payload, source: _1.source)) }
  end

  def hello(**o) = Packet.new(opcode: :hello, as: 100, tlvs: [{ type: :parameter, k: [1, 0, 1, 0, 0, 0], hold_time: 15 }], **o)

  def update(flags: [], routes: 3)
    tlvs = (1..routes).map { |i| { type: :ipv4_internal, next_hop: '0.0.0.0', delay: 100, bandwidth: 256, prefix: "10.#{i}.0.0/16" } }
    Packet.new(opcode: :update, as: 100, sequence: 5, flags: flags, tlvs: tlvs)
  end

  def test_signed_and_checked_in_both_modes
    %i[md5 hmac_sha_256].each do |type|
      [hello, hello(ack: 3), update, update(flags: [:init], routes: 0),
       Packet.new(opcode: :query, as: 100, sequence: 9, tlvs: update.tlvs.first(1))].each do |pk|
        s = auth(type).sign(pk, source: '10.0.0.1')
        assert s.checksum_ok?
        assert_kind_of TLV::Authentication, s.tlvs.first
        assert_equal pk.tlvs, s.tlvs.drop(1)
        assert_nil auth(type).check(s.encode, source: '10.0.0.1'), "#{type} #{pk.opcode}"
      end
    end
  end

  def test_what_fails
    s = auth(:md5).sign(update, source: '10.0.0.1').encode
    assert_match(/no authentication TLV first/, auth(:md5).check(update.encode, source: '10.0.0.1'))
    assert_match(/type md5, not hmac_sha_256/, auth(:hmac_sha_256).check(s, source: '10.0.0.1'))
    h = auth(:hmac_sha_256).sign(hello, source: '10.0.0.1').encode
    assert_match(/does not check/, auth(:hmac_sha_256).check(h, source: '10.0.0.2'), 'the address is in the key')
    tampered = h.dup
    tampered[-1] = (tampered.getbyte(-1) ^ 1).chr
    assert_match(/does not check/, auth(:hmac_sha_256).check(tampered, source: '10.0.0.1'))
  end

  # FRR's MD5 leaves parts of a packet out of its digest: a HELLO's
  # K-values, an UPDATE's last 20 octets, and in an INIT the key. Held
  # here, so a change to it is seen; docs/authentication.md.
  def test_what_frrs_md5_leaves_out
    a = auth(:md5)
    digest = ->(pk) { a.sign(pk, source: '10.0.0.1').tlvs.first.digest }
    other_k = Packet.new(opcode: :hello, as: 100, tlvs: [{ type: :parameter, k: [1, 1, 1, 0, 0, 0], hold_time: 15 }])
    assert_equal digest.(hello), digest.(other_k), "a HELLO's K-values"
    seq = { type: :sequence, addresses: %w[10.0.0.2 10.0.0.3 10.0.0.4] }
    long = ->(k) { Packet.new(opcode: :hello, as: 100, tlvs: [{ type: :parameter, k: k, hold_time: 15 }, seq]) }
    assert_operator a.sign(long.([1, 0, 1, 0, 0, 0]), source: '10.0.0.1').encode.bytesize, :>, 80
    assert_equal digest.(long.([1, 0, 1, 0, 0, 0])), digest.(long.([1, 1, 1, 0, 0, 0])),
                 "a HELLO past 80 octets: FRR hashes every HELLO as a HELLO"
    last = update(routes: 2)
    changed = Packet.new(last.encode.b.tap { _1[-1] = "\x7f" })
    assert_equal digest.(last), digest.(changed), "an UPDATE's last octet"
    assert_not_equal digest.(update(routes: 2)), digest.(update(routes: 1)), 'the rest is covered'
    init = update(flags: [:init], routes: 0)
    assert_equal digest.(init), auth(:md5, 'another').sign(init, source: '10.0.0.1').tlvs.first.digest, 'an INIT: no key'
  end

  def test_a_long_md5_key_is_hashed_whole
    long = 'k' * 20
    s = auth(:md5, long).sign(hello, source: '10.0.0.1').encode
    assert_nil auth(:md5, long).check(s, source: '10.0.0.1')
    assert_match(/does not check/, auth(:md5, 'k' * 16).check(s, source: '10.0.0.1'))
  end

  def test_the_key_is_never_shown
    a = auth(:md5, 'topsecret', key_id: 4)
    assert_equal '#<EIGRP::Auth md5 key 4>', a.inspect
    refute_includes a.to_s, 'topsecret'
    assert_raise(NoMethodError) { a.key }
    assert_equal [1, 0], [auth(:md5).key_id, auth(:hmac_sha_256).key_id]
  end
end
