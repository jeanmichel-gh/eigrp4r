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

# EIGRP::Metric: RFC 7868 5.6.1, classic.
class Metric_Test < Test::Unit::TestCase
  include EIGRP

  FIXTURES = File.expand_path('../fixtures', __dir__)

  # 5.6.1.1's Ethernet: 10 Mbps and 1 ms give 256,000 and 25,600.
  def test_the_rfc_ethernet
    m = Metric.link(bandwidth: 10_000, delay: 100)
    assert_equal 256_000, m.bandwidth
    assert_equal 25_600, m.delay
    assert_equal 281_600, m.composite
  end

  # "truncate before applying the scaling factor": 10^7 / 1544 is 6476.68.
  def test_bandwidth_is_truncated_before_scaling
    assert_equal 6476 * 256, Metric.link(bandwidth: 1544, delay: 2000).bandwidth
  end

  # What FRR's eigrpd sent for its connected networks.
  def test_frr_connected_networks
    routes = Pcap.eigrp(File.join(FIXTURES, 'frr-plain.pcap')).flat_map do |raw|
      Packet.new(raw.payload).tlvs.select { _1.to_hash[:type] == :ipv4_internal }
    end
    refute_empty routes
    routes.each do |t|
      assert_equal Metric.link.to_tlv.slice(:delay, :bandwidth), t.to_hash.slice(:delay, :bandwidth)
      assert_equal 28_160, Metric.of(t).composite
    end
  end

  # One hop further: delays add, the slowest link and the smallest MTU stay.
  def test_through
    slow = Metric.link(bandwidth: 10_000, delay: 100, mtu: 1400)
    far = Metric.link.through(slow)
    assert_equal 2560 + 25_600, far.delay
    assert_equal 256_000, far.bandwidth
    assert_equal 1400, far.mtu
    assert_equal 1, far.hop_count
    assert_equal 256_000 + 2560 + 25_600, far.composite
  end

  def test_unreachable
    assert Metric.unreachable.unreachable?
    assert_equal Metric::INFINITY, Metric.unreachable.composite
    assert Metric.link.through(Metric.unreachable).unreachable?
    assert_equal Metric::INFINITY, Metric.new(0xffff_fffe, 0xffff_ffff, 1500, 0, 255, 1).composite
  end

  # 5.6.1.1 with K2 and K5: 256 * (K1*BW + K2*BW/(256-LOAD) + K3*DELAY) *
  # K5/(REL+K4), with the 256 already in the fields.
  def test_k_values
    m = Metric.new(25_600, 256_000, 1500, 0, 200, 128)
    assert_equal 256_000 + (256_000 / 128) + 25_600, m.composite([1, 1, 1, 0, 0, 0])
    assert_equal ((256_000 + 25_600) * 1) / (200 + 0), m.composite([1, 0, 1, 0, 1, 0])
    assert_equal 25_600, m.composite([0, 0, 1, 0, 0, 0])
  end
end
