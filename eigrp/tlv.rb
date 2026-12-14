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

require 'eigrp/capture/field'
require 'eigrp/codec'

module EIGRP
  # The TLVs of RFC 7868 6.6 to 6.9, found by type through a registry.
  #
  #   |  Type high    |  Type low     |            Length             |
  #   |                    Value (variable length)                    |
  #
  # Length counts the type, the length and the value (6.6.2).
  #
  #   TLV.new(type: :parameter, k: [1, 0, 1, 0, 0, 0], hold_time: 15)  # a hash
  #   TLV.new(octets)                                                  # wire bytes
  #   TLV.new(other)                                                   # another TLV
  #   TLV::Parameter.new(hold_time: 15)                                # field values
  #
  # A type no class reads is kept as TLV::Unknown with its octets, and
  # goes out the same (6.6: "Fields that are tagged and not recognized
  # can be skipped over"). So is a TLV whose value its class cannot read
  # whole: a Length that is wrong for its type, or a destination cut
  # short. Its reason says which; EIGRP::Validation reads it.
  module TLV
    # Every type RFC 7868 names, 6.7 to 6.9. Those with no class here
    # (peer information, which 6.7.6 reserves; peer termination, whose
    # address list 6.7.7 does not encode; the multiprotocol request,
    # whose value 6.9.1 does not give) are kept as Unknown, by name.
    TYPES = {
      parameter: 0x0001, authentication: 0x0002, sequence: 0x0003,
      software_version: 0x0004, multicast_sequence: 0x0005,
      peer_information: 0x0006, peer_termination: 0x0007, tid_list: 0x0008,
      ipv4_internal: 0x0102, ipv4_external: 0x0103, ipv4_community: 0x0104,
      ipv6_internal: 0x0402, ipv6_external: 0x0403, ipv6_community: 0x0404,
      mp_request: 0x0601, mp_internal: 0x0602, mp_external: 0x0603
    }.freeze

    CLASSES = {}

    # Each type's name in the packet pane.
    CAPTURE_NAMES = {
      parameter: 'Parameter', authentication: 'Authentication', sequence: 'Sequence',
      software_version: 'Software Version', multicast_sequence: 'Next Multicast Sequence',
      peer_information: 'Peer Information', peer_termination: 'Peer Termination', tid_list: 'Topology ID List',
      ipv4_internal: 'IPv4 Internal Route', ipv4_external: 'IPv4 External Route', ipv4_community: 'IPv4 Community',
      ipv6_internal: 'IPv6 Internal Route', ipv6_external: 'IPv6 External Route', ipv6_community: 'IPv6 Community',
      mp_request: 'Multiprotocol Request', mp_internal: 'Multiprotocol Internal Route',
      mp_external: 'Multiprotocol External Route'
    }.freeze

    module_function

    def register(name, klass)
      CLASSES[TYPES.fetch(name)] = klass
    end

    # A TLV from a hash, its wire bytes or another TLV.
    def new(arg)
      case arg
      when String then parse(arg)
      when Base then parse(arg.encode)
      when Hash
        type = Codec.number_of('TLV type', arg.fetch(:type) { raise ArgumentError, 'a TLV hash needs its type' }, TYPES, 16)
        return Unknown.new(arg) if arg.key?(:value) || !CLASSES.key?(type)

        CLASSES[type].new(arg)
      else raise ArgumentError, "invalid argument, #{arg.inspect}"
      end
    end

    # The name of a type, or its number when RFC 7868 gives it none.
    def name(type)
      Codec.name_of(type, TYPES)
    end

    def parse(octets)
      raise ArgumentError, "a TLV is at least 4 octets, got #{octets.bytesize}" if octets.bytesize < 4

      type, length = octets.unpack('nn')
      # Read alone, a TLV is the octets its Length gives, and any after
      # them are its trailer, written back (ldp4r's rule). A Length below
      # 4 or past the octets lies, and is kept as it came.
      trailer = ''.b
      if length.between?(4, octets.bytesize - 1)
        trailer = octets.byteslice(length..)
        octets = octets.byteslice(0, length)
      end
      value = octets.byteslice(4..)
      klass = CLASSES[type]
      if klass
        tlv = klass.allocate
        reason = tlv.send(:parse, value)
        if reason == true
          tlv.instance_variable_set(:@length, length == 4 + value.bytesize ? nil : length)
          tlv.instance_variable_set(:@trailer, trailer)
          return tlv
        end
      end
      Unknown.new(type: type, value: value, length: length, reason: klass ? reason : nil, trailer: trailer)
    end

    # What every TLV class has. A subclass gives NAME, set (its fields
    # from a hash), parse (from its value's octets: true when it read them
    # whole, else a reason), value (its value's octets) and fields (its
    # fields for to_hash).
    class Base
      def initialize(arg = nil, **fields)
        case arg
        when nil then build(fields)
        when Hash then build(arg)
        when String, Base
          other = TLV.parse(arg.is_a?(String) ? arg : arg.encode)
          raise ArgumentError, "#{other.class} octets, not #{self.class}" unless other.instance_of?(self.class)

          other.instance_variables.each { instance_variable_set(_1, other.instance_variable_get(_1)) }
        else raise ArgumentError, "invalid argument, #{arg.inspect}"
        end
      end

      def type
        TYPES.fetch(self.class::NAME)
      end

      # The Length field as it goes out: as given, else 4 and the value,
      # which must fit its 16 bits.
      def length
        @length || Codec.computed('Length', 4 + value.bytesize, 16)
      end

      def encode
        [type, length].pack('nn') + value + trailer
      end

      # The octets given past the TLV's Length when it was read alone, or
      # given as trailer:, written back after it. Not counted in Length.
      def trailer
        @trailer || ''.b
      end

      def to_shex
        encode.unpack1('H*')
      end

      # The TLV's fields at +offset+ in a frame, for the packet pane
      # (EIGRP::Capture): the type and length, then capture_value's.
      def to_capture(offset = 0)
        f = Capture.method(:field)
        size = 4 + value.bytesize
        named = TYPES.key(type)
        kids = [f.('type', offset, 2, type, named ? format('0x%04x %s', type, named) : format('0x%04x', type)),
                f.('length', offset + 2, 2, length, length == size ? length.to_s : "#{length}, the value has #{size - 4} octets")]
        kids.concat(capture_value(offset + 4))
        kids << f.('trailer', offset + size, trailer.bytesize, Capture.hex(trailer)) unless trailer.empty?
        f.(capture_name, offset, size + trailer.bytesize, nil, to_s, children: kids)
      end

      def to_hash
        h = { type: self.class::NAME }.merge(fields)
        h[:length] = @length unless @length.nil?
        h[:trailer] = trailer unless trailer.empty?
        h
      end

      def ==(other)
        other.is_a?(Base) && encode == other.encode
      end
      alias eql? ==

      def hash
        encode.hash
      end

      private

      def capture_name
        named = CAPTURE_NAMES[TYPES.key(type)]
        named ? "#{named} TLV" : format('TLV 0x%04x', type)
      end

      # The value's fields; its octets, unless a class reads them.
      def capture_value(at)
        value.empty? ? [] : [Capture.field('value', at, value.bytesize, Capture.hex(value))]
      end

      def f(...) = Capture.field(...)

      def build(fields)
        fields = fields.dup
        name = fields.delete(:type)
        if name && Codec.number_of('TLV type', name, TYPES, 16) != type
          raise ArgumentError, "type #{name.inspect} given to #{self.class}"
        end

        @length = fields.key?(:length) ? Codec.int('length', fields.delete(:length), 16) : nil
        @trailer = Codec.binary(fields.delete(:trailer) || '')
        unknown = fields.keys - self.class::KEYS
        raise ArgumentError, "unknown #{self.class::NAME} field #{unknown.join(', ')}" unless unknown.empty?

        set(fields)
        @length = nil if @length == 4 + value.bytesize
      end
    end

    # A TLV kept as its octets: a type no class reads, or a value its
    # class could not read whole. type is a name or a number; value is its
    # octets. reason, not part of the wire, says why its class did not
    # read it: :layout, its Length or contents do not fit the type's
    # layout; :family, an address family the class does not read.
    class Unknown < Base
      KEYS = %i[value reason].freeze

      attr_reader :value, :reason

      def type
        @type
      end

      def name
        TLV.name(@type)
      end

      def to_hash
        h = { type: name, value: @value }
        h[:length] = @length unless @length.nil?
        h[:trailer] = trailer unless trailer.empty?
        h
      end

      def to_s
        format('Unknown TLV %s (0x%04x), length: %d', name, @type, length)
      end

      private

      def capture_name = @reason ? "#{super}, not read (#{@reason})" : super

      private

      def build(fields)
        fields = fields.dup
        @type = Codec.number_of('TLV type', fields.delete(:type), TYPES, 16)
        length = fields.delete(:length)
        @trailer = Codec.binary(fields.delete(:trailer) || '')
        unknown = fields.keys - KEYS
        raise ArgumentError, "unknown TLV field #{unknown.join(', ')}" unless unknown.empty?

        @value = Codec.binary(fields.fetch(:value, ''))
        @reason = fields[:reason]
        @length = length.nil? || length == 4 + @value.bytesize ? nil : Codec.int('length', length, 16)
      end
    end
  end
end

require 'eigrp/tlv/generic'
require 'eigrp/tlv/route'
require 'eigrp/tlv/capture'
