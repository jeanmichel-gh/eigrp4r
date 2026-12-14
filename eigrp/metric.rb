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

module EIGRP
  # The classic vector metric of RFC 7868 5.6.1 and 6.8.2, and the
  # composite distance DUAL compares.
  #
  # The fields are as they cross the wire, scaled already: +delay+ is the
  # sum of delays in tens of microseconds times 256, and +bandwidth+ is
  # 256 times 10^7 over the slowest bandwidth in kbps. So the composite
  # of 5.6.1.1 has its leading 256 in the fields, and with the default
  # K-values it is bandwidth + delay: FRR's eigrpd sends its connected
  # networks with 25600 and 2560, 100 Mbps and 100 us, so 28160
  # (test/fixtures/frr-plain.pcap). A delay of 0xFFFFFFFF is unreachable.
  # The errata on metrics (5242, 8355) are on the wide metric only.
  Metric = Struct.new(:delay, :bandwidth, :mtu, :hop_count, :reliability, :load)

  class Metric
    # A delay of all ones: unreachable (6.8.2).
    UNREACHABLE = 0xffff_ffff
    # The composite of an unreachable destination, and the largest.
    INFINITY = 0xffff_ffff

    # A link's own vector, from what is configured on an interface:
    # +bandwidth+ in kbps and +delay+ in tens of microseconds, as Cisco
    # and FRR configure them. 5.6.1.1: "truncate before applying the
    # scaling factor".
    def self.link(bandwidth: 100_000, delay: 10, mtu: 1500, reliability: 255, load: 1)
      new(delay * 256, (10**7 / bandwidth) * 256, mtu, 0, reliability, load)
    end

    # The vector of a route TLV, or of a Hash with its fields.
    def self.of(tlv)
      h = tlv.respond_to?(:to_hash) ? tlv.to_hash : tlv
      new(h.fetch(:delay, 0), h.fetch(:bandwidth, 0), h.fetch(:mtu, 1500), h.fetch(:hop_count, 0),
          h.fetch(:reliability, 255), h.fetch(:load, 1))
    end

    def self.unreachable
      new(UNREACHABLE, 0, 0, 0, 0, 0)
    end

    def unreachable?
      delay == UNREACHABLE
    end

    # The vector one hop further, over +link+ (5.6.1.1): delays add,
    # the slowest bandwidth (the largest scaled value) stays, and so do
    # the smallest MTU and reliability and the largest load.
    def through(link)
      return Metric.unreachable if unreachable? || link.unreachable?

      Metric.new([delay + link.delay, UNREACHABLE].min, [bandwidth, link.bandwidth].max, [mtu, link.mtu].min,
                 [hop_count + 1, 255].min, [reliability, link.reliability].min, [load, link.load].max)
    end

    # 5.6.1.1, with the K-values of the Parameter TLV:
    #
    #   K1*BW + (K2*BW)/(256-LOAD) + K3*DELAY, times K5/(REL+K4) when K5
    #   is not 0.
    #
    # In integers, as Cisco and FRR compute it. An unreachable vector, or
    # one past 32 bits, is INFINITY.
    def composite(k = TLV::Parameter::DEFAULT_K)
      return INFINITY if unreachable?

      k1, k2, k3, k4, k5 = k
      m = (k1 * bandwidth) + ((k2 * bandwidth) / (256 - load)) + (k3 * delay)
      m = (m * k5) / (reliability + k4) unless k5.zero?
      [m, INFINITY].min
    end

    # The fields a route TLV takes.
    def to_tlv
      { delay: delay, bandwidth: bandwidth, mtu: mtu, hop_count: hop_count, reliability: reliability, load: load }
    end
  end
end
