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
require_relative 'net'

# Authentication on the wire (routescope docs/design/eigrp.md, step 7,
# "From step 7's measurements"; docs/authentication.md), root:
#
# - two eigrp4rd: with the same key in each mode they come up and each
#   installs the other's loopback; with another key neither hears the
#   other;
# - eigrp4rd and FRR's eigrpd, natively (Ubuntu's 10.5.1) or in
#   EIGRP4R_FRR_IMAGE's container (10.7.1), what each release does. No
#   adjacency comes up with FRR in either mode. eigrp4rd checks FRR's
#   packets: with FRR's key, an MD5 HELLO from FRR is taken and FRR stays
#   pending; with another key it fails. Under HMAC-SHA-256 FRR 10.7.1's
#   HELLOs check and its other packets, unsigned, are discarded (the
#   owner's decision, 2026-12-14); 10.5.1's digests never check. FRR
#   takes none of ours: 10.7.1's MD5 check reads the IP header, 10.5.1
#   drops every signed HELLO. So FRR accepting what we sign stays
#   unverified.
#
# EIGRP4R_REQUIRE_FRR makes a run that cannot start fail.
class Auth_Interop_Test < Test::Unit::TestCase
  MODES = %w[md5 hmac-sha-256].freeze

  def setup
    why = Net.missing
    if why
      flunk "EIGRP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['EIGRP4R_REQUIRE_FRR']
      omit(why)
    end
    @nets = []
  end

  def teardown = @nets&.each(&:close)

  def net(kinds, mode, keys)
    Net.new("au#{@nets.size}", kinds, [[*kinds.keys, { delay: 100 }]], auth: { mode: mode, keys: keys }).tap { @nets << _1 }
  end

  def findings(n, node) = n.log(node).scan(/finding: auth_mismatch: ([^(\n]*)/).flatten.map(&:strip).uniq

  def test_two_eigrp4rd
    MODES.each do |mode|
      n = net({ a: :eigrp4rd, b: :eigrp4rd }, mode, { a: 'secret', b: 'secret' })
      n.start(:a)
      n.start(:b)
      ok = n.wait_for(20) { n.next_hops(:a, "#{n[:b].loopback}/32").any? && n.next_hops(:b, "#{n[:a].loopback}/32").any? }
      assert ok, "#{mode}: up, and each other's loopback\n#{n.log(:a)}"
      assert_empty findings(n, :a), mode

      w = net({ a: :eigrp4rd, b: :eigrp4rd }, mode, { a: 'secret', b: 'other' })
      w.start(:a)
      w.start(:b)
      sleep 6
      assert_equal [[], []], [w.neighbors(:a), w.neighbors(:b)], mode
      assert_equal ["the #{mode} digest does not check with our key"], findings(w, :a), mode
    end
  end

  def frr_net(mode, our_key)
    n = net({ e: :eigrp4rd, f: :frr }, mode, { e: our_key, f: 'secret' })
    n.start(:f)
    n.start(:e)
    sleep 12
    n
  end

  def pending(n) = (n.cli(:e, 'show.neighbors') || []).map { [_1['address'], _1['state']] }

  def release(n) = n.frr_version[/\d+\.\d+\.\d+/]

  def test_md5_with_frr
    n = frr_net('md5', 'secret')
    frr = n.address(:f, :e)
    assert_equal [[frr, 'pending']], pending(n), "FRR's HELLOs taken\n#{n.log(:e)}"
    assert_empty findings(n, :e), "every packet FRR sent checks, #{release(n)}"
    assert_empty n.neighbors(:f), 'FRR takes none of ours'
    assert_match(/eigrp_check_md5 checksum mismatch/, n.log(:f), 'FRR 10.7.1 reads the IP header') if release(n) == '10.7.1'

    w = frr_net('md5', 'other')
    assert_empty pending(w)
    assert_equal ['the md5 digest does not check with our key'], findings(w, :e)
  end

  def test_hmac_sha_256_with_frr
    n = frr_net('hmac-sha-256', 'secret')
    frr = n.address(:f, :e)
    if release(n) == '10.5.1'
      assert_empty pending(n), "10.5.1's digests never check"
      assert_equal ['the hmac-sha-256 digest does not check with our key'], findings(n, :e)
    else
      assert_equal [[frr, 'pending']], pending(n), "FRR's HELLOs taken\n#{n.log(:e)}"
      assert_equal ['no authentication TLV first, at octet 20'], findings(n, :e), 'its other packets, unsigned, discarded'
    end
    assert_empty n.neighbors(:f)

    w = frr_net('hmac-sha-256', 'other')
    assert_empty pending(w)
    assert_include findings(w, :e), 'the hmac-sha-256 digest does not check with our key'
  end
end
