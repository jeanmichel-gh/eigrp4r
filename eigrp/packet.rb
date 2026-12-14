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

require 'eigrp/codec'
require 'eigrp/tlv'

module EIGRP
  # An EIGRP packet, RFC 7868 6.5: the 20-octet header, then TLVs.
  #
  #   |Header Version | Opcode        |           Checksum            |
  #   |                             Flags                             |
  #   |                        Sequence Number                        |
  #   |                     Acknowledgment Number                     |
  #   | Virtual Router ID             |   Autonomous System Number    |
  #
  # Built four ways, as bfd4r's and bgp4r's classes are:
  #
  #   Packet.new(opcode: :hello, as: 100, tlvs: [{ type: :parameter }])  # field values
  #   Packet.new({ opcode: :hello, as: 100 })                            # a hash
  #   Packet.new(octets)                                                 # wire bytes
  #   Packet.new(other)                                                  # another instance
  #
  # **Building is never validated.** Any version, opcode, flag, sequence,
  # checksum or TLV goes out as asked: this library is for negative
  # testing. Only a value too wide for its field is refused. The checksum
  # is worked out unless given. EIGRP::Validation holds the receive rules.
  #
  # A packet read from the wire keeps every octet: its checksum as it
  # came, each TLV (one no class reads as TLV::Unknown), and the octets
  # after the last whole TLV as its trailer. encode gives back what
  # arrived.
  class Packet
    VERSION = 2
    SIZE = 20

    # 6.5's opcodes. 6 to 9 are reserved (IPXSAP, PROBE, ACK and one
    # unnamed): an ACK is a HELLO with a non-zero acknowledgment number.
    OPCODES = { update: 1, request: 2, query: 3, reply: 4, hello: 5, sia_query: 10, sia_reply: 11 }.freeze

    # 6.5's four flags.
    FLAGS = { init: 0x01, cr: 0x02, rs: 0x04, eot: 0x08 }.freeze

    FIELDS = { version: [VERSION, 8], opcode: [5, 8], flags: [0, 32], sequence: [0, 32],
               ack: [0, 32], vrid: [0, 16], as: [0, 16] }.freeze
    ALWAYS = %i[opcode as].freeze
    KEYS = (FIELDS.keys + %i[checksum tlvs trailer]).freeze

    attr_reader :version, :sequence, :ack, :vrid, :as, :tlvs, :trailer

    def initialize(arg = nil, **fields)
      case arg
      when nil then set(**fields)
      when String then parse(arg)
      when Packet then parse(arg.encode)
      when Hash then set(**arg)
      else raise ArgumentError, "invalid argument, #{arg.inspect}"
      end
    end

    # The opcode's name, or its number when 6.5 gives it none.
    def opcode
      Codec.name_of(@opcode, OPCODES)
    end

    # The flags' names, or the number when a bit has none.
    def flags
      Codec.flags_out(@flags, FLAGS)
    end

    FLAGS.each { |name, bit| define_method(:"#{name}?") { @flags & bit != 0 } }

    # 6.5: "A HELLO packet with a non-zero ACK field should be decoded as
    # an ACK packet rather than a HELLO packet."
    def ack?
      @opcode == OPCODES[:hello] && @ack != 0
    end

    # The checksum as it goes out: as given or read, else worked out.
    def checksum
      @checksum || computed_checksum
    end

    # The checksum the packet's octets call for, 6.5: over the whole
    # packet, with the checksum field zero.
    def computed_checksum
      Codec.checksum(octets(0))
    end

    def checksum_ok?
      checksum == computed_checksum
    end

    # The first TLV of a type, by name.
    def tlv(name)
      @tlvs.find { _1.to_hash[:type] == name }
    end

    # 6.7.7: a HELLO whose Parameters TLV has K1 to K5 at 255 is how older
    # Cisco routers, and FRR's eigrpd 10.7.1, say the adjacency is reset.
    def goodbye?
      p = tlv(:parameter)
      p.respond_to?(:goodbye?) && p.goodbye?
    end

    def encode
      octets(checksum)
    end

    def to_shex
      encode.unpack1('H*')
    end

    def to_hash
      h = {}
      FIELDS.each do |name, (default, _)|
        value = instance_variable_get(:"@#{name}")
        next unless ALWAYS.include?(name) || value != default

        h[name] = name == :opcode ? opcode : (name == :flags ? flags : value)
      end
      h[:checksum] = @checksum unless @checksum.nil? || @checksum == computed_checksum
      h[:tlvs] = @tlvs.map(&:to_hash) unless @tlvs.empty?
      h[:trailer] = @trailer unless @trailer.empty?
      h
    end

    # tcpdump 4.99's -v lines for the header, joined:
    #   EIGRP v2, opcode: Update (1), chksum: 0x6cac, Flags: [End-of-Table], seq: 0x00000002, ack: 0x00000001, VRID: 0, AS: 100, length: 29
    # length counts the TLVs, as tcpdump's does.
    # The packet's fields at +offset+ in a frame, for the packet pane
    # (EIGRP::Capture): the header of 6.5, then each TLV's, then any
    # trailer.
    def to_capture(offset = 0)
      f = Capture.method(:field)
      o = offset
      set = FLAG_NAMES.filter_map { |name, text| text if @flags & FLAGS[name] != 0 }
      bits = FLAGS.map { |name, bit| f.(FLAG_NAMES[name], o + 4, 4, @flags & bit != 0 ? 1 : 0, @flags & bit != 0 ? 'set' : 'not set', mask: bit) }
      other = 0xffff_ffff & ~FLAGS.values.sum
      bits << f.('other flags', o + 4, 4, (@flags & other) >> 4, format('0x%08x', @flags & other), mask: other)
      sum = checksum_ok? ? format('0x%04x', checksum) : format('0x%04x, wrong: 0x%04x expected', checksum, computed_checksum)
      kids = [f.('version', o, 1, @version, @version.to_s),
              f.('opcode', o + 1, 1, @opcode, "#{@opcode} #{OPCODE_NAMES.fetch(@opcode, 'unknown')}"),
              f.('checksum', o + 2, 2, checksum, sum),
              f.('flags', o + 4, 4, @flags, set.empty? ? 'none' : set.join(', '), children: bits),
              f.('sequence', o + 8, 4, @sequence, @sequence.to_s),
              f.('acknowledgment', o + 12, 4, @ack, @ack.to_s),
              f.('virtual router ID', o + 16, 2, @vrid, @vrid.to_s),
              f.('autonomous system', o + 18, 2, @as, @as.to_s)]
      at = o + SIZE
      @tlvs.each do |t|
        kids << t.to_capture(at)
        at += 4 + t.value.bytesize + t.trailer.bytesize
      end
      kids << f.('trailer', at, @trailer.bytesize, Capture.hex(@trailer)) unless @trailer.empty?
      f.('EIGRP', o, at + @trailer.bytesize - o, nil,
         format('%s, AS %d, seq %d, ack %d', OPCODE_NAMES.fetch(@opcode, "opcode #{@opcode}"), @as, @sequence, @ack),
         children: kids)
    end

    def to_s
      set = FLAG_NAMES.filter_map { |name, text| text if @flags & FLAGS[name] != 0 }
      format('EIGRP v%d, opcode: %s (%d), chksum: 0x%04x, Flags: [%s], seq: 0x%08x, ack: 0x%08x, VRID: %d, AS: %d, length: %d',
             @version, OPCODE_NAMES.fetch(@opcode, 'unknown'), @opcode, checksum,
             set.empty? ? 'none' : set.join(', '), @sequence, @ack, @vrid, @as, encode.bytesize - SIZE)
    end

    # tcpdump 4.99's words for the opcodes and flags it names, read from its
    # output (test/unit/tcpdump_test.rb holds them to it where tcpdump is
    # installed); RFC 7868 6.5's names for the opcodes it does not.
    OPCODE_NAMES = { 1 => 'Update', 2 => 'Request', 3 => 'Query', 4 => 'Reply', 5 => 'Hello',
                     6 => 'IPX SAP', 7 => 'Probe', 8 => 'Ack', 10 => 'SIA-Query', 11 => 'SIA-Reply' }.freeze
    TCPDUMP_OPCODES = [1, 3, 4, 5, 6, 7].freeze
    FLAG_NAMES = { init: 'Init', cr: 'Conditionally Received', rs: 'Restart', eot: 'End-of-Table' }.freeze

    def ==(other)
      other.is_a?(Packet) && encode == other.encode
    end
    alias eql? ==

    def hash
      encode.hash
    end

    private

    def octets(sum)
      [@version, @opcode, sum, @flags, @sequence, @ack, @vrid, @as].pack('CCnNNNnn') +
        @tlvs.map(&:encode).join.b + @trailer
    end

    def parse(octets)
      raise ArgumentError, "an EIGRP packet is at least #{SIZE} octets, got #{octets.bytesize}" if octets.bytesize < SIZE

      @version, @opcode, @checksum, @flags, @sequence, @ack, @vrid, @as = octets.unpack('CCnNNNnn')
      @tlvs = []
      at = SIZE
      # 6.6: a TLV whose Length is under 4 or runs past the packet is
      # malformed; it and what follows are kept as the trailer.
      while octets.bytesize - at >= 4
        length = octets.byteslice(at + 2, 2).unpack1('n')
        break if length < 4 || at + length > octets.bytesize

        @tlvs << TLV.new(octets.byteslice(at, length))
        at += length
      end
      @tlvs.freeze
      @trailer = octets.byteslice(at..).b
    end

    def set(**fields)
      unknown = fields.keys - KEYS
      raise ArgumentError, "unknown Packet field #{unknown.join(', ')}" unless unknown.empty?

      FIELDS.each do |name, (default, bits)|
        value = fields.fetch(name, default)
        value = Codec.number_of('opcode', value, OPCODES, bits) if name == :opcode
        value = Codec.flags_in('flags', value, FLAGS, bits) if name == :flags
        instance_variable_set(:"@#{name}", Codec.int(name.to_s, value, bits))
      end
      @checksum = fields[:checksum].nil? ? nil : Codec.int('checksum', fields[:checksum], 16)
      @tlvs = fields.fetch(:tlvs, []).map { _1.is_a?(TLV::Base) ? _1 : TLV.new(_1) }.freeze
      @trailer = Codec.binary(fields.fetch(:trailer, ''))
    end
  end
end
