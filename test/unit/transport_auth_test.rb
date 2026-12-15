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
require_relative '../support/wire'
require_relative '../support/pcap'

# Authentication in EIGRP::Transport and EIGRP::Router: each packet sent
# on an interface with an Auth goes signed, and one received there that
# does not check is discarded (RFC 7868 6.7.2; docs/authentication.md).
class TransportAuth_Test < Test::Unit::TestCase
  include EIGRP

  A = '10.0.0.1'
  B = '10.0.0.2'
  ROUTE = '10.9.0.0/16'

  def auth(type = :md5, key = 'secret') = Auth.new(type: type, key: key)

  # Two routers with DUAL, b advertising ROUTE, each with its Auth.
  def pair(a_auth, b_auth)
    w = Wire.new
    w.eigrp(:a, { 'eth0' => [:lan, A] }, auth: { 'eth0' => a_auth }, hello_interval: 1, hold_time: 3)
    w.eigrp(:b, { 'eth0' => [:lan, B], 'lo' => [:b_lo, '10.9.0.1'] }, auth: { 'eth0' => b_auth },
                                                                       hello_interval: 1, hold_time: 3, passive: ['lo'])
    w[:a].start
    w[:b].start
    w[:b].network(ROUTE, 'lo')
    w.run(10)
    w
  end

  def up?(w, name, address) = w.neighbor(name, address)&.up?

  def mismatches(w, name)
    w.events(name, Transport::Discard).select { |d| d.findings.any? { _1.name == :auth_mismatch } }
  end

  def test_the_same_key_comes_up_and_the_route_passes
    %i[md5 hmac_sha_256].each do |type|
      w = pair(auth(type), auth(type))
      assert up?(w, :a, B), type.to_s
      assert_equal [[B, 'eth0']], w[:a].kernel[ROUTE], type.to_s
      assert_empty mismatches(w, :a), type.to_s
      assert w.hops.all? { _1.packet.tlvs.first.is_a?(TLV::Authentication) }, "#{type}: every packet signed"
    end
  end

  def test_another_key_never_comes_up
    %i[md5 hmac_sha_256].each do |type|
      w = pair(auth(type), auth(type, 'wrong'))
      assert_nil w.neighbor(:a, B), type.to_s
      refute w.neighbor(:b, A)&.up?, type.to_s
      assert_match(/digest does not check/, mismatches(w, :a).first.findings.first.to_s, type.to_s)
    end
  end

  # One side with authentication and the other without: each discards
  # the other's packets, 6.7.2 both ways.
  def test_one_side_without
    w = pair(auth, nil)
    assert_nil w.neighbor(:a, B)
    assert_nil w.neighbor(:b, A)
    assert_match(/no authentication TLV first/, mismatches(w, :a).first.findings.first.to_s)
    assert_match(/an authentication TLV, and none is in use/, mismatches(w, :b).first.findings.first.to_s)
  end

  # FRR's own packets, as captured, given to a Transport at its peer's
  # address with the key both used.
  def replay(file, us, them, type)
    scheduler = Runtime::Scheduler.new(Runtime::ManualClock.new)
    out = []
    t = Transport.new(scheduler: scheduler, as: 100, interfaces: { 'eth0' => us }, output: ->(e) { out << e },
                      auth: { 'eth0' => auth(type) })
    t.start
    Pcap.eigrp("test/fixtures/#{file}.pcap").select { _1.source == them }.each do |r|
      t.receive(r.payload, interface: 'eth0', source: them, multicast: r.destination == '224.0.0.10')
    end
    [t, out.grep(Transport::Discard).select { |d| d.findings.any? { _1.name == :auth_mismatch } }]
  end

  # Under MD5 FRR 10.5.1 and 10.7.1 sign every packet, and each checks.
  # The only one discarded is 10.7.1's first HELLO, sent before vtysh
  # gave it its key.
  def test_frrs_md5_packets_are_taken
    { 'frr-md5-up' => ['10.7.1', 1], 'frr-10.5.1-md5-up' => ['10.5.1', 0] }.each do |file, (release, early)|
      t, discarded = replay(file, '10.0.1.1', '10.0.1.2', :md5)
      assert_equal [[:hello, nil]] * early, discarded.map { [_1.packet.opcode, _1.packet.tlv(:authentication)] }, release
      refute_nil t.neighbor('eth0', '10.0.1.2'), release
    end
  end

  # Under HMAC-SHA-256 FRR 10.7.1 signs its HELLOs and nothing else: it
  # is heard, its INIT and UPDATEs are discarded, and it stays pending
  # (the owner's decision, 2026-12-14).
  def test_frrs_unsigned_packets_are_discarded_under_hmac_sha_256
    t, discarded = replay('frr-hmac-sha-256', '10.88.0.11', '10.88.0.12', :hmac_sha_256)
    assert_equal :pending, t.neighbor('eth0', '10.88.0.12').state
    assert_equal [%i[update init], %i[update]], discarded.map { |d| [d.packet.opcode, d.packet.init? ? :init : nil].compact }
    assert(discarded.all? { |d| d.findings.first.to_s.include?('no authentication TLV first') })
  end

  def test_a_key_changed_while_running
    w = pair(auth, auth)
    assert up?(w, :a, B)
    w[:a].transport.authenticate('eth0', auth(:md5, 'new'))
    w.run(5)
    assert_nil w.neighbor(:a, B), 'gone at its Hold Time'
    w[:b].transport.authenticate('eth0', auth(:md5, 'new'))
    w.run(10)
    assert up?(w, :a, B), 'back with the same key'
    assert_raise(ArgumentError) { w[:a].transport.authenticate('eth9', auth) }
  end
end
