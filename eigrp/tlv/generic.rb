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
    # 0x0001 PARAMETER_TYPE, RFC 7868 6.7.1: the K-values and the hold
    # time, in seconds.
    #
    #   |       K1      |       K2      |       K3      |       K4      |
    #   |       K5      |       K6      |           Hold Time           |
    class Parameter < Base
      NAME = :parameter
      KEYS = %i[k hold_time].freeze
      # 6.7.1's default weights, and 5.3.2's hold time: three hellos of 5 s.
      DEFAULT_K = [1, 0, 1, 0, 0, 0].freeze

      attr_reader :k, :hold_time

      def value
        @k.pack('C6') + [@hold_time].pack('n')
      end

      def fields
        { k: @k, hold_time: @hold_time }
      end

      # 6.7.7: "Older Cisco routers implement this [peer termination]
      # using the Parameters TLV with all K-values set to 255 (except K6)."
      def goodbye?
        @k.first(5).all?(255)
      end

      def to_s
        format('General Parameters TLV (0x0001), length: %d, holdtime: %ds, k1 %d, k2 %d, k3 %d, k4 %d, k5 %d, k6 %d',
               length, @hold_time, *@k)
      end

      private

      def set(fields)
        k = fields.fetch(:k, DEFAULT_K)
        raise ArgumentError, "k #{k.inspect}: six K-values" unless k.is_a?(Array) && k.size == 6

        @k = k.map { Codec.int('K-value', _1, 8) }.freeze
        @hold_time = Codec.int('hold_time', fields.fetch(:hold_time, 15), 16)
      end

      def parse(value)
        return :layout unless value.bytesize == 8

        *k, @hold_time = value.unpack('C6n')
        @k = k.freeze
        true
      end
    end
    register(:parameter, Parameter)

    # 0x0002 AUTHENTICATION_TYPE, RFC 7868 6.7.2. Its value as FRR's
    # eigrpd 10.7.1 sends it (test/fixtures/frr-md5.pcap and
    # frr-hmac-sha-256.pcap) and as Wireshark's dissector reads it:
    #
    #   |          Auth Type            |          Auth Length          |
    #   |                            Key ID                             |
    #   |                         Key Sequence                          |
    #   |                     Null Pad (8 octets)                       |
    #   |                    Digest (Auth Length octets)                |
    #
    # 6.7.2's figure shows one octet each for the type and the length, and
    # no key ID, sequence or pad; no sender was seen to follow it. Auth
    # Type 2 is MD5 (6.7.2.1), 3 HMAC-SHA-256 (6.7.2.2). Auth Length is
    # worked out from the digest unless given. EIGRP::Auth computes the
    # digest (eigrp/auth.rb).
    class Authentication < Base
      NAME = :authentication
      KEYS = %i[auth_type auth_length key_id key_sequence pad digest].freeze
      AUTH_TYPES = { md5: 2, hmac_sha_256: 3 }.freeze
      PAD = ("\0" * 8).b.freeze

      attr_reader :key_id, :key_sequence, :pad, :digest

      def auth_type
        Codec.name_of(@auth_type, AUTH_TYPES)
      end

      def auth_length
        @auth_length || Codec.computed('Auth Length', @digest.bytesize, 16)
      end

      def value
        [@auth_type, auth_length, @key_id, @key_sequence].pack('nnNN') + @pad + @digest
      end

      def fields
        h = { auth_type: auth_type }
        h[:auth_length] = @auth_length unless @auth_length.nil?
        h[:key_id] = @key_id unless @key_id.zero?
        h[:key_sequence] = @key_sequence unless @key_sequence.zero?
        h[:pad] = @pad unless @pad == PAD
        h[:digest] = @digest
        h
      end

      def to_s
        format('Authentication TLV (0x0002), length: %d, %s, key %d, sequence %d',
               length, auth_type, @key_id, @key_sequence)
      end

      private

      def set(fields)
        @auth_type = Codec.number_of('auth_type', fields.fetch(:auth_type, :md5), AUTH_TYPES, 16)
        @auth_length = fields.key?(:auth_length) ? Codec.int('auth_length', fields[:auth_length], 16) : nil
        @key_id = Codec.int('key_id', fields.fetch(:key_id, 0), 32)
        @key_sequence = Codec.int('key_sequence', fields.fetch(:key_sequence, 0), 32)
        @pad = Codec.binary(fields.fetch(:pad, PAD))
        @digest = Codec.binary(fields.fetch(:digest, ''))
        @auth_length = nil if @auth_length == @digest.bytesize
      end

      def parse(value)
        return :layout if value.bytesize < 20

        @auth_type, length, @key_id, @key_sequence = value.unpack('nnNN')
        @pad = value.byteslice(12, 8)
        @digest = value.byteslice(20..)
        @auth_length = length == @digest.bytesize ? nil : length
        true
      end
    end
    register(:authentication, Authentication)

    # 0x0003 SEQUENCE_TYPE, RFC 7868 6.7.3: the neighbors that must not
    # enter Conditionally Received mode.
    #
    #   |Address Length |                 Protocol Address              |
    #
    # repeated. An address of 4 or 16 octets is text; any other length
    # (IPX's 10, 6.7.3) is a hash, { octets: "..." }.
    class Sequence < Base
      NAME = :sequence
      KEYS = %i[addresses].freeze

      attr_reader :addresses

      def value
        @addresses.map do |a|
          octets = a.is_a?(Hash) ? a[:octets] : Codec.address_octets('address', a, a.include?(':') ? 6 : 4)
          [Codec.computed('Address Length', octets.bytesize, 8)].pack('C') + octets
        end.join.b
      end

      def fields
        { addresses: @addresses }
      end

      def to_s
        format('Sequence TLV (0x0003), length: %d, addresses: %s', length,
               @addresses.map { _1.is_a?(Hash) ? _1[:octets].unpack1('H*') : _1 }.join(', '))
      end

      private

      def set(fields)
        @addresses = fields.fetch(:addresses, []).map do |a|
          next { octets: Codec.binary(a.fetch(:octets)) } if a.is_a?(Hash)

          Codec.address_octets('address', a, a.include?(':') ? 6 : 4)
          a
        end.freeze
      end

      def parse(value)
        out = []
        at = 0
        while at < value.bytesize
          n = value.getbyte(at)
          return :layout if at + 1 + n > value.bytesize

          octets = value.byteslice(at + 1, n)
          out << ([4, 16].include?(n) ? Codec.address(octets) : { octets: octets })
          at += 1 + n
        end
        @addresses = out.freeze
        true
      end
    end
    register(:sequence, Sequence)

    # 0x0004 SOFTWARE_VERSION_TYPE, RFC 7868 6.7.4, 8 octets long as
    # erratum 5030 corrects the figure's 12; FRR's eigrpd 10.7.1 sends 8.
    #
    #   |Vendor Major V.|Vendor Minor V.| EIGRP Major V.| EIGRP Minor V.|
    #
    # The EIGRP version is the TLV format: 1.2 for the classic TLVs of
    # 6.8, 2.0 for the multiprotocol ones of 6.9. The vendor version is
    # eigrp4r's.
    class SoftwareVersion < Base
      NAME = :software_version
      FIELDS = %i[vendor_major vendor_minor eigrp_major eigrp_minor].freeze
      KEYS = FIELDS
      DEFAULTS = { vendor_major: 0, vendor_minor: 1, eigrp_major: 1, eigrp_minor: 2 }.freeze

      attr_reader(*FIELDS)

      def value
        FIELDS.map { instance_variable_get(:"@#{_1}") }.pack('C4')
      end

      def fields
        FIELDS.to_h { [_1, instance_variable_get(:"@#{_1}")] }
      end

      # tcpdump 4.99's words.
      def to_s
        format('Software Version TLV (0x0004), length: %d, IOS version: %d.%d, EIGRP version %d.%d',
               length, @vendor_major, @vendor_minor, @eigrp_major, @eigrp_minor)
      end

      private

      def set(fields)
        FIELDS.each { instance_variable_set(:"@#{_1}", Codec.int(_1.to_s, fields.fetch(_1, DEFAULTS[_1]), 8)) }
      end

      def parse(value)
        return :layout unless value.bytesize == 4

        @vendor_major, @vendor_minor, @eigrp_major, @eigrp_minor = value.unpack('C4')
        true
      end
    end
    register(:software_version, SoftwareVersion)

    # 0x0005 MULTICAST_SEQUENCE_TYPE, RFC 7868 6.7.5: the sequence number
    # of the next multicast packet, sent with a SEQUENCE TLV (5.2).
    class MulticastSequence < Base
      NAME = :multicast_sequence
      KEYS = %i[sequence].freeze

      attr_reader :sequence

      def value
        [@sequence].pack('N')
      end

      def fields
        { sequence: @sequence }
      end

      def to_s
        format('Multicast Sequence TLV (0x0005), length: %d, sequence: %d', length, @sequence)
      end

      private

      def set(fields)
        @sequence = Codec.int('sequence', fields.fetch(:sequence, 0), 32)
      end

      def parse(value)
        return :layout unless value.bytesize == 4

        @sequence = value.unpack1('N')
        true
      end
    end
    register(:multicast_sequence, MulticastSequence)

    # 0x0008 TID_LIST_TYPE, RFC 7868 6.7.8: the sub-topologies a router
    # supports. 6.7.8 gives only "Topology Identification List
    # (variable)"; this is the layout Wireshark's dissector reads, a flags
    # field, the list's length in octets, then 16-bit TIDs (6.9.1's TID is
    # 16 bits). No peer was seen to send it.
    #
    #   |             Flags             |            Length             |
    #   |        TID            |       TID          | ...              |
    class TidList < Base
      NAME = :tid_list
      KEYS = %i[flags tid_length tids].freeze

      attr_reader :flags, :tids

      def tid_length
        @tid_length || Codec.computed('TID Length', @tids.size * 2, 16)
      end

      def value
        [@flags, tid_length, *@tids].pack('nnn*')
      end

      def fields
        h = { tids: @tids }
        h[:flags] = @flags unless @flags.zero?
        h[:tid_length] = @tid_length unless @tid_length.nil?
        h
      end

      def to_s
        format('TID List TLV (0x0008), length: %d, TIDs: %s', length, @tids.join(', '))
      end

      private

      def set(fields)
        @flags = Codec.int('flags', fields.fetch(:flags, 0), 16)
        @tid_length = fields.key?(:tid_length) ? Codec.int('tid_length', fields[:tid_length], 16) : nil
        @tids = fields.fetch(:tids, []).map { Codec.int('TID', _1, 16) }.freeze
        @tid_length = nil if @tid_length == @tids.size * 2
      end

      def parse(value)
        return :layout if value.bytesize < 4 || value.bytesize.odd?

        @flags, length, *tids = value.unpack('nnn*')
        @tids = tids.freeze
        @tid_length = length == @tids.size * 2 ? nil : length
        true
      end
    end
    register(:tid_list, TidList)
  end
end
