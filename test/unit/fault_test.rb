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

# The catalog against Validation (routescope docs/design/eigrp.md,
# "Tests"): each entry, in its context, makes the one finding it is
# named for, with the action and section it says.
class Fault_Test < Test::Unit::TestCase
  include EIGRP

  AS = 100
  PEER = '10.0.1.2'

  def test_one_entry_per_finding
    assert_equal Validation::RULES.keys.sort, Fault.names.sort
  end

  def test_each_entry_makes_its_finding
    Fault.names.each do |name|
      findings = Validation.check(Fault.wire(name, as: AS), **Fault.context(name, as: AS, peer: PEER))
      assert_equal [name], findings.map(&:name), name
      assert_equal Fault.expect(name), findings.first.action, name
    end
  end

  def test_expect_and_section_are_the_rules
    Fault.names.each do |name|
      action, section = Validation::RULES.fetch(name)
      assert_equal action, Fault.expect(name), name
      assert_equal section, Fault.rfc(name), name
    end
  end

  # All but the one wrong thing is what a correct peer sends: in the
  # same context, the peer's correct packets make no finding.
  def test_the_correct_packets_make_none
    Fault.names.each do |name|
      ctx = Fault.context(name, as: AS, peer: PEER).merge(source: PEER).except(:auth)
      assert_equal [], Validation.check(Fault.hello(AS), **ctx).map(&:name), name
    end
    up = Fault.context(:duplicate, as: AS, peer: PEER).merge(last_sequence: 1, last_packet: Fault.init(AS))
    assert_equal [], Validation.check(Fault.update(AS, sequence: 2), **up)
    assert_equal [], Validation.check(Fault.init(AS, ack: 5), **up.except(:last_sequence, :last_packet), neighbor: :pending)
  end

  def test_before
    assert_equal [], Fault.before(:bad_version, as: AS)
    assert_equal [2], Fault.before(:duplicate, as: AS).map(&:sequence)
    assert_equal 3, Fault.context(:out_of_order, as: AS)[:last_sequence]
    assert_equal 1, Fault.context(:not_in_cr_mode, as: AS)[:last_sequence]
    assert_nil Fault.context(:update_from_pending, as: AS)[:last_sequence]
  end

  def test_the_options
    assert Fault.multicast?(:ack_on_multicast)
    assert_equal :pending, Fault.state(:update_from_pending)
    assert_equal '2001:db8::2', Fault.context(:source_not_link_local, as: AS, peer: PEER)[:source]
    assert_equal PEER, Fault.context(:bad_version, as: AS, peer: PEER)[:source]
    assert_equal 12, Fault.wire(:truncated, as: AS).bytesize
    assert_equal 1, Packet.new(Fault.wire(:as_mismatch, as: 0xffff)).as
    assert_match(/RFC 7868 5\.2/, Fault.rfc(:duplicate))
    assert_raise(ArgumentError) { Fault.build(:nothing, as: AS) }
  end
end
