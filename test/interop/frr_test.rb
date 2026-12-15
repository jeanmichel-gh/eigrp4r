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

$LOAD_PATH.unshift(File.expand_path('../..', __dir__))
require 'test/unit'
require 'eigrp4r'
require_relative 'lab'

# The wire check against FRR's eigrpd (routescope
# docs/design/protocol-conventions.md, amendment 1, stage 1): each side
# originates a route and the other takes it. Our side is
# EIGRP::Transport on a raw socket (test/interop/speaker.rb); FRR runs
# natively in a network namespace. Root. EIGRP4R_REQUIRE_FRR makes a run
# that cannot start FRR fail rather than omit.
#
# What FRR 10.5.1 does that we record and do not chase: it ignores an
# INIT that crosses its own, and takes our retransmission of it 5 s
# later as a peer restart, so the adjacency forms on the second INIT;
# it writes the classic MTU little-endian (1500 arrives as 0xdc0500);
# and it keeps a gone neighbor's route, installed, for a minute and
# more. docs/interop.md.
class FrrWire_Test < Test::Unit::TestCase
  include EIGRP

  def setup
    reason = Lab.missing
    if reason
      flunk("EIGRP4R_REQUIRE_FRR is set: #{reason}") if ENV['EIGRP4R_REQUIRE_FRR']
      omit(reason)
    end
    @lab = Lab.new('eigrp4r-wire').start
  end

  def teardown
    @lab&.stop
  end

  def up?
    @lab.events.any? { _1['event'] == 'up' }
  end

  def frr_takes_our_route?
    r = @lab.frr_route(Lab::OUR_PREFIX)
    r && r['protocol'] == 'eigrp' && r['nexthops'].any? { _1['ip'] == Lab::OURS }
  end

  def our_deliveries_of(prefix)
    @lab.events.select { _1['event'] == 'deliver' }
        .flat_map { _1['tlvs'] }.select { _1['type'] == 'ipv4_internal' && Array(_1['prefix']).include?(prefix) }
  end

  def test_each_side_takes_the_others_route
    ok = @lab.wait_for(40) { up? && frr_takes_our_route? && !our_deliveries_of(Lab::PEER_PREFIX).empty? }
    assert ok, "no adjacency and routes both ways in 40 s\n#{@lab.frr('show ip eigrp neighbors')}\n" \
               "#{@lab.speaker_output}\n#{@lab.frr_logs}"
    assert_include @lab.frr_neighbors, Lab::OURS

    # FRR's route to our prefix is installed, through us.
    route = @lab.frr_route(Lab::OUR_PREFIX)
    assert route['installed']
    assert_equal [Lab::OURS], route['nexthops'].map { _1['ip'] }

    # Every packet FRR sent us comes back byte for byte through our codec,
    # with a good checksum and no TLV we could not parse.
    received = @lab.events.select { _1['event'] == 'receive' }.map { [_1['hex']].pack('H*') }
    assert_operator received.size, :>=, 4
    received.each do |octets|
      pk = Packet.new(octets)
      assert_equal octets, pk.encode
      assert pk.checksum_ok?
      assert_empty pk.tlvs.grep(TLV::Unknown), pk.to_s
    end
    assert_empty @lab.events.select { _1['event'] == 'discard' && _1['findings'].any? { |f| !f.start_with?('duplicate') } }
  end

  # 6.7.7: FRR reads our goodbye and drops us at once, well before the
  # 15 s Hold Time. What it does with our route then is its own
  # behaviour, recorded above.
  def test_our_goodbye
    assert @lab.wait_for(40) { up? && frr_takes_our_route? }, @lab.frr('show ip eigrp neighbors')
    @lab.stop_speaker
    assert @lab.wait_for(3) { @lab.frr_neighbors.empty? }, @lab.frr('show ip eigrp neighbors')
    assert_match(/PEER-TERMINATION received/, File.read(File.join(@lab.dir, 'frr.log')))
  end
end
