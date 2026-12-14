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
  module TLV
    # The route TLVs: classic (RFC 7868 6.8), community, and multiprotocol
    # with the wide metric (6.9). Each is a list of fields in wire order,
    # read and written by Layout, then destinations to the end of the TLV.
    #
    # A destination is a prefix as text, "192.0.2.0/24". prefix takes one,
    # or an Array of them: 6.8.4 shows one destination, and Wireshark's
    # dissector reads as many as fill the TLV, so both go out and come back.
    module Layout
      # 6.8.1's flags, in the classic metric's and the exterior's Flags
      # Field: bit 0 is the low-order bit, as 6.9.2's OPAQUE flags give
      # the same three as 0x01, 0x02 and 0x04.
      ROUTE_FLAGS = { source_withdraw: 0x01, candidate_default: 0x02, active: 0x04 }.freeze
      # 6.9.2's Opaque Flags.
      OPAQUE_FLAGS = { source_withdraw: 0x01, candidate_default: 0x02, active: 0x04, replicated: 0x08 }.freeze
      # 6.2's External Protocol values.
      PROTOCOLS = { igrp: 1, eigrp: 2, static: 3, rip: 4, hello: 5, ospf: 6, isis: 7,
                    egp: 8, bgp: 9, idrp: 10, connected: 11 }.freeze
      # 6.3's address families that carry IP destinations.
      AFIS = { ipv4: 1, ipv6: 2 }.freeze
      # The tables of the fields that take names.
      NAMES = { flags: ROUTE_FLAGS, external_flags: ROUTE_FLAGS, opaque_flags: OPAQUE_FLAGS,
                external_protocol: PROTOCOLS, afi: AFIS }.freeze
      FLAG_FIELDS = %i[flags external_flags opaque_flags].freeze

      # A delay of all ones is unreachable: 0xFFFFFFFF classic (6.8.2),
      # 0xFFFFFFFFFFFF wide (6.9.2).
      UNREACHABLE_DELAY = 0xffff_ffff
      UNREACHABLE_WIDE = 0xffff_ffff_ffff

      module_function

      # A field's octets. size is octets for an integer, :id for a 32-bit
      # identifier written as dotted text, :address for the family's
      # address.
      def pack(value, size, family)
        case size
        when :id then Codec.address_octets('router ID', value, 4)
        when :address then Codec.address_octets('next hop', value, family)
        else [value].pack('Q>').byteslice(8 - size, size)
        end
      end

      def unpack(octets, at, size, family)
        n = width(size, family)
        return nil if at + n > octets.bytesize

        raw = octets.byteslice(at, n)
        [size.is_a?(Integer) ? ("\0".b * (8 - n) + raw).unpack1('Q>') : Codec.address(raw), at + n]
      end

      def width(size, family)
        case size
        when :id then 4
        when :address then family == 4 ? 4 : 16
        else size
        end
      end

      # A field from a hash: names to numbers, text checked.
      def take(name, value, size, family)
        if size.is_a?(Integer)
          table = NAMES[name]
          bits = size * 8
          return Codec.flags_in(name.to_s, value, table, bits) if FLAG_FIELDS.include?(name)
          return Codec.number_of(name.to_s, value, table, bits) if table

          return Codec.int(name.to_s, value, bits)
        end
        pack(value, size, family)
        value
      end

      # A field for to_hash: numbers to names.
      def show(name, value)
        return Codec.flags_out(value, NAMES[name]) if FLAG_FIELDS.include?(name)
        return Codec.name_of(value, NAMES[name]) if NAMES.key?(name)

        value
      end
    end

    # What every route TLV has: fields in wire order (SPEC, each
    # [name, size, default]), some always in to_hash (ALWAYS), then the
    # destinations.
    class Route < Base
      def prefixes
        @prefixes
      end

      # One prefix as text, or the Array when there are more.
      def prefix
        @prefixes.size == 1 ? @prefixes.first : @prefixes
      end

      def value
        spec.map { |name, size, _| Layout.pack(field(name), size, family) }.join.b + extra +
          @prefixes.map { Codec.encode_destination(_1, family) }.join.b
      end

      def fields
        h = {}
        spec.each do |name, _, default|
          v = field(name)
          h[name] = Layout.show(name, v) if self.class::ALWAYS.include?(name) || v != stored_default(name, default)
        end
        h[:prefix] = prefix
        h
      end

      def [](name)
        Layout.show(name, field(name))
      end

      private

      def field(name)
        instance_variable_get(:"@#{name}")
      end

      def stored_default(name, default)
        default.is_a?(Proc) ? default.(family) : Layout.take(name, default, spec.find { _1[0] == name }[1], family)
      end

      # Octets between the fixed fields and the destinations: none but in
      # the multiprotocol TLVs' extended attributes, which come in SPEC.
      def extra
        ''.b
      end

      def set(fields)
        spec.each do |name, size, default|
          default = default.(family) if default.is_a?(Proc)
          instance_variable_set(:"@#{name}", Layout.take(name, fields.fetch(name, default), size, family))
        end
        prefixes = fields.fetch(:prefix) { raise ArgumentError, "#{self.class::NAME} needs a prefix" }
        prefixes = Array(prefixes)
        raise ArgumentError, "#{self.class::NAME} needs a prefix" if prefixes.empty?

        prefixes.each { Codec.encode_destination(_1, family) }
        @prefixes = prefixes.map(&:dup).freeze
      end

      def parse(value)
        at = 0
        spec.each do |name, size, _|
          got = Layout.unpack(value, at, size, family)
          return :layout unless got

          instance_variable_set(:"@#{name}", got[0])
          at = got[1]
        end
        @prefixes = Codec.decode_destinations(value.byteslice(at..), family)&.freeze
        @prefixes ? true : :layout
      end
    end

    # The classic route TLVs, RFC 7868 6.8.5 and 6.8.6:
    #
    #   |                   Next-Hop Forwarding Address                 |
    #   |                Exterior Section (external only)               |
    #   |                     Vector Metric Section                     |
    #   |                      Destination Section                      |
    #
    # The vector metric, 6.8.2:
    #
    #   |                          Scaled Delay                         |
    #   |                          Scaled Bandwidth                     |
    #   |                   MTU                         | Hop Count     |
    #   | Reliability   |       Load    | Internal Tag  | Flags Field   |
    #
    # The exterior section, 6.8.3:
    #
    #   |                      Router Identifier (RID)                  |
    #   |               External Autonomous System (AS) Number          |
    #   |                        Administrative Tag                     |
    #   |                    External Protocol Metric                   |
    #   |           Reserved            |Extern Protocol|  Flags Field  |
    #
    # Delay and bandwidth are the scaled values on the wire: delay in tens
    # of microseconds times 256, bandwidth 2,560,000,000 over the kb/s
    # (6.8.2). A delay of 0xFFFFFFFF is unreachable. A next hop of zero is
    # the packet's source.
    class Classic < Route
      METRIC = [[:delay, 4, 0], [:bandwidth, 4, 0], [:mtu, 3, 1500], [:hop_count, 1, 0],
                [:reliability, 1, 255], [:load, 1, 1], [:internal_tag, 1, 0], [:flags, 1, []]].freeze
      EXTERIOR = [[:origin_router, :id, '0.0.0.0'], [:external_as, 4, 0], [:admin_tag, 4, 0],
                  [:external_metric, 4, 0], [:external_reserved, 2, 0],
                  [:external_protocol, 1, 0], [:external_flags, 1, []]].freeze
      NEXT_HOP = [:next_hop, :address, ->(f) { f == 4 ? '0.0.0.0' : '::' }].freeze
      ALWAYS = %i[delay bandwidth origin_router external_protocol].freeze

      def family
        self.class::FAMILY
      end

      def spec
        [NEXT_HOP] + (self.class::EXTERNAL ? EXTERIOR : []) + METRIC
      end

      def unreachable?
        @delay == Layout::UNREACHABLE_DELAY
      end

      # tcpdump 4.99's words, then the metric.
      def to_s
        format('%s %s routes TLV (0x%04x), length: %d, prefix: %s, nexthop: %s, delay %d, bandwidth %d, mtu %d, hop %d, reliability %d, load %d',
               family == 4 ? 'IP' : 'IPv6', self.class::EXTERNAL ? 'External' : 'Internal', type, length,
               @prefixes.join(' '), @next_hop, @delay, @bandwidth, @mtu, @hop_count, @reliability, @load)
      end

      KEYS = (([NEXT_HOP] + EXTERIOR + METRIC).map(&:first) + [:prefix]).freeze
    end

    class Ipv4Internal < Classic
      NAME = :ipv4_internal
      FAMILY = 4
      EXTERNAL = false
      KEYS = (Classic::KEYS - Classic::EXTERIOR.map(&:first)).freeze
    end
    register(:ipv4_internal, Ipv4Internal)

    class Ipv4External < Classic
      NAME = :ipv4_external
      FAMILY = 4
      EXTERNAL = true
    end
    register(:ipv4_external, Ipv4External)

    class Ipv6Internal < Classic
      NAME = :ipv6_internal
      FAMILY = 6
      EXTERNAL = false
      KEYS = (Classic::KEYS - Classic::EXTERIOR.map(&:first)).freeze
    end
    register(:ipv6_internal, Ipv6Internal)

    class Ipv6External < Classic
      NAME = :ipv6_external
      FAMILY = 6
      EXTERNAL = true
    end
    register(:ipv6_external, Ipv6External)

    # The community TLVs, RFC 7868 6.8.5.3 and 6.8.6.3 (erratum 6852: the
    # second is for IPv6 destinations):
    #
    #   |                 Destination (4 or 16 octets)                  |
    #   |            Reserved           |       Community Length        |
    #   |                         Community List                        |
    #
    # Each community is 8 octets, 6.4: a 2-octet type and a 6-octet value,
    # here { type: 0x8800, value: 0x... }. Community Length counts the list
    # alone, and is worked out unless given.
    class Community < Base
      KEYS = %i[destination reserved community_length communities].freeze

      attr_reader :destination, :reserved, :communities

      def family
        self.class::FAMILY
      end

      def community_length
        @community_length || Codec.computed('Community Length', @communities.size * 8, 16)
      end

      def value
        Codec.address_octets('destination', @destination, family) + [@reserved, community_length].pack('nn') +
          @communities.map { |c| [c[:type]].pack('n') + [c[:value]].pack('Q>').byteslice(2, 6) }.join.b
      end

      def fields
        h = { destination: @destination }
        h[:reserved] = @reserved unless @reserved.zero?
        h[:community_length] = @community_length unless @community_length.nil?
        h[:communities] = @communities
        h
      end

      def to_s
        format('%s Community TLV (0x%04x), length: %d, destination: %s, communities: %s',
               family == 4 ? 'IP' : 'IPv6', type, length, @destination,
               @communities.map { format('%04x:%012x', _1[:type], _1[:value]) }.join(' '))
      end

      private

      def set(fields)
        @destination = fields.fetch(:destination, family == 4 ? '0.0.0.0' : '::')
        Codec.address_octets('destination', @destination, family)
        @reserved = Codec.int('reserved', fields.fetch(:reserved, 0), 16)
        @community_length = fields.key?(:community_length) ? Codec.int('community_length', fields[:community_length], 16) : nil
        @communities = fields.fetch(:communities, []).map do |c|
          { type: Codec.int('community type', c.fetch(:type), 16), value: Codec.int('community value', c.fetch(:value), 48) }
        end.freeze
        @community_length = nil if @community_length == @communities.size * 8
      end

      def parse(value)
        n = family == 4 ? 4 : 16
        return :layout if value.bytesize < n + 4 || (value.bytesize - n - 4) % 8 != 0

        @destination = Codec.address(value.byteslice(0, n))
        @reserved, length = value.byteslice(n, 4).unpack('nn')
        list = value.byteslice(n + 4..)
        @communities = list.bytes.each_slice(8).map do |s|
          { type: (s[0] << 8) | s[1], value: ("\0\0".b + s[2, 6].pack('C*')).unpack1('Q>') }
        end.freeze
        @community_length = length == list.bytesize ? nil : length
        true
      end
    end

    class Ipv4Community < Community
      NAME = :ipv4_community
      FAMILY = 4
    end
    register(:ipv4_community, Ipv4Community)

    class Ipv6Community < Community
      NAME = :ipv6_community
      FAMILY = 6
    end
    register(:ipv6_community, Ipv6Community)

    # The multiprotocol route TLVs, RFC 7868 6.9, with the wide metric:
    #
    #   |               AFI             |             TID               |  6.9.1
    #   |                    Router Identifier (RID)                    |
    #   |    Offset     |   Priority    | Reliability   |        Load   |  6.9.2
    #   |               MTU                             |   Hop Count   |
    #   |                     Delay (6 octets)                          |
    #   |                     Bandwidth (6 octets)                      |
    #   |               Reserved        |         Opaque Flags          |
    #   |            Extended Attributes (Offset 16-bit words)          |
    #   |                Next Hop (4 or 16 octets)                      |
    #   |            Exterior Section, external only (16 octets)        |  6.9.4
    #   |                         Destinations                          |  6.9.5
    #
    # The RFC places the AFI before the TID (6.9.1), and its exterior
    # section has no administrative tag (6.9.4). It does not place the next
    # hop or the exterior: they come where Wireshark's dissector reads them,
    # after the wide metric. Wireshark also reads the TID before the AFI
    # and a 20-octet exterior with a tag. No peer was seen to send these
    # TLVs (FRR's eigrpd 10.7.1 sends classic ones), so this layout is the
    # RFC's, checked by our own octets, and unverified against a peer.
    #
    # Delay is in picoseconds per kilobit and bandwidth in kb/s, neither
    # scaled (6.9.2); all ones is unreachable. The extended attributes
    # (6.9.3) are kept as their octets, and Offset is their size in 16-bit
    # words unless given.
    class Multiprotocol < Route
      HEAD = [[:afi, 2, :ipv4], [:tid, 2, 0], [:router_id, :id, '0.0.0.0']].freeze
      WIDE = [[:priority, 1, 0], [:reliability, 1, 255], [:load, 1, 1], [:mtu, 3, 1500],
              [:hop_count, 1, 0], [:delay, 6, 0], [:bandwidth, 6, 0], [:reserved, 2, 0],
              [:opaque_flags, 2, []]].freeze
      NEXT_HOP = Classic::NEXT_HOP
      EXTERIOR = [[:origin_router, :id, '0.0.0.0'], [:external_as, 4, 0], [:external_metric, 4, 0],
                  [:external_reserved, 2, 0], [:external_protocol, 1, 0], [:external_flags, 1, []]].freeze
      ALWAYS = %i[afi router_id delay bandwidth origin_router external_protocol].freeze
      KEYS = ((HEAD + WIDE + [NEXT_HOP] + EXTERIOR).map(&:first) + %i[offset extended prefix]).freeze

      attr_reader :extended

      def family
        @afi == 2 ? 6 : 4
      end

      def offset
        return @offset if @offset
        raise ArgumentError, "extended is #{@extended.bytesize} octets, odd; Offset counts 16-bit words, give offset:" if @extended.bytesize.odd?

        Codec.computed('Offset', @extended.bytesize / 2, 8)
      end

      def value
        head = HEAD.map { |name, size, _| Layout.pack(field(name), size, family) }.join.b
        wide = [offset].pack('C') + WIDE.map { |name, size, _| Layout.pack(field(name), size, family) }.join.b
        tail = ([NEXT_HOP] + (self.class::EXTERNAL ? EXTERIOR : [])).map { |name, size, _| Layout.pack(field(name), size, family) }.join.b
        head + wide + @extended + tail + @prefixes.map { Codec.encode_destination(_1, family) }.join.b
      end

      def fields
        h = super
        h[:offset] = @offset unless @offset.nil?
        h[:extended] = @extended unless @extended.empty?
        h[:prefix] = h.delete(:prefix)
        h
      end

      def unreachable?
        @delay == Layout::UNREACHABLE_WIDE
      end

      def to_s
        format('Multiprotocol %s routes TLV (0x%04x), length: %d, AFI %s, TID %d, RID %s, prefix: %s, nexthop: %s, delay %d, bandwidth %d',
               self.class::EXTERNAL ? 'External' : 'Internal', type, length, Codec.name_of(@afi, Layout::AFIS),
               @tid, @router_id, @prefixes.join(' '), @next_hop, @delay, @bandwidth)
      end

      private

      def spec
        HEAD + WIDE + [NEXT_HOP] + (self.class::EXTERNAL ? EXTERIOR : [])
      end

      def set(fields)
        @afi = Layout.take(:afi, fields.fetch(:afi, :ipv4), 2, nil)
        raise ArgumentError, "afi #{fields[:afi].inspect}: eigrp4r encodes ipv4 (1) and ipv6 (2) destinations" unless [1, 2].include?(@afi)

        @offset = fields.key?(:offset) ? Codec.int('offset', fields[:offset], 8) : nil
        @extended = Codec.binary(fields.fetch(:extended, ''))
        super
      end

      def parse(value)
        return :layout if value.bytesize < 8

        @afi = value.unpack1('n')
        return :family unless [1, 2].include?(@afi)

        at = 8
        @tid, = value.byteslice(2, 2).unpack('n')
        @router_id = Codec.address(value.byteslice(4, 4))
        return :layout if value.bytesize < at + 24

        offset = value.getbyte(at)
        at += 1
        WIDE.each do |name, size, _|
          v, at = Layout.unpack(value, at, size, family)
          instance_variable_set(:"@#{name}", v)
        end
        return :layout if value.bytesize < at + offset * 2

        @extended = value.byteslice(at, offset * 2)
        @offset = nil
        at += offset * 2
        ([NEXT_HOP] + (self.class::EXTERNAL ? EXTERIOR : [])).each do |name, size, _|
          got = Layout.unpack(value, at, size, family)
          return :layout unless got

          instance_variable_set(:"@#{name}", got[0])
          at = got[1]
        end
        @prefixes = Codec.decode_destinations(value.byteslice(at..), family)&.freeze
        @prefixes ? true : :layout
      end
    end

    class MpInternal < Multiprotocol
      NAME = :mp_internal
      EXTERNAL = false
      KEYS = (Multiprotocol::KEYS - Multiprotocol::EXTERIOR.map(&:first)).freeze
    end
    register(:mp_internal, MpInternal)

    class MpExternal < Multiprotocol
      NAME = :mp_external
      EXTERNAL = true
    end
    register(:mp_external, MpExternal)
  end
end
