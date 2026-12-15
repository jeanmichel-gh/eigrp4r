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

require 'ipaddr'

module EIGRP
  # What the codec classes share: the checks a constructor makes on a
  # field, flags as names, addresses and the destination encoding of RFC
  # 7868 6.8.4 and 6.9.5.
  module Codec
    module_function

    # A field's value, refused only when it cannot be put in the field:
    # anything else goes out as asked (building is never validated).
    def int(name, value, bits)
      max = (1 << bits) - 1
      raise ArgumentError, "#{name} #{value.inspect} does not fit (0 to #{max})" unless value.is_a?(Integer) && value.between?(0, max)

      value
    end

    # A length or count the codec works out, when it fits its field. One
    # that does not would wrap on the wire, so it raises; an explicit
    # value is sent as given, and is how to send a length that lies.
    def computed(name, value, bits)
      max = (1 << bits) - 1
      return value if value <= max

      raise ArgumentError, "#{name} would be #{value}, past its field's #{max}; give it explicitly to send another"
    end

    def binary(value)
      String.new(value, encoding: Encoding::BINARY)
    end

    # Flags as an Array of names, or an Integer when a bit has no name.
    # Either goes in; to_hash gives the names when every bit has one.
    def flags_in(name, value, table, bits)
      case value
      when Integer then int(name, value, bits)
      when Array
        value.sum do |f|
          next int(name, f, bits) if f.is_a?(Integer)

          table.fetch(f) { raise ArgumentError, "unknown #{name} #{f.inspect}, one of #{table.keys.join(', ')}" }
        end
      else raise ArgumentError, "#{name} #{value.inspect}: an Array of names or an Integer"
      end
    end

    def flags_out(value, table)
      names = table.select { |_, bit| value & bit != 0 }.keys
      names.sum { table[_1] } == value ? names : value
    end

    # A name for a number, as the RFC gives it, or the number itself.
    def name_of(value, table)
      table.key(value) || value
    end

    def number_of(name, value, table, bits)
      value = table.fetch(value) { raise ArgumentError, "unknown #{name} #{value.inspect}, one of #{table.keys.join(', ')}" } if value.is_a?(Symbol)
      int(name, value, bits)
    end

    # An IPv4 or IPv6 address as text, from its octets.
    def address(octets)
      IPAddr.new_ntoh(octets).to_s
    end

    # An address's octets, from its text. family: 4 or 6.
    def address_octets(name, text, family)
      ip = IPAddr.new(text)
      raise ArgumentError, "#{name} #{text.inspect} is not an IPv#{family} address" unless family == 4 ? ip.ipv4? : ip.ipv6?

      ip.hton
    rescue IPAddr::InvalidAddressError
      raise ArgumentError, "#{name} #{text.inspect} is not an IPv#{family} address"
    end

    # The octets of a destination's address, RFC 7868 6.8.4 and 6.9.5:
    #   IPv4: ((Bit Count - 1) / 8) + 1, none for the default network (0)
    #   IPv6: (Bit Count == 128) ? 16 : ((x / 8) + 1)
    # So an IPv6 /64 takes nine octets, as the RFC writes it, and as
    # Wireshark's dissector reads it.
    def destination_size(bits, family)
      if family == 4
        bits.zero? ? 0 : ((bits - 1) / 8) + 1
      else
        bits == 128 ? 16 : (bits / 8) + 1
      end
    end

    # One destination: the bit count, then its octets. Bits past the
    # prefix go out as zeros.
    def encode_destination(text, family)
      addr, bits = text.split('/', 2)
      max = family == 4 ? 32 : 128
      bits = bits ? Integer(bits, 10) : max
      int('prefix length', bits, 8)
      size = destination_size(bits, family)
      octets = address_octets('prefix', addr, family)
      octets += "\0".b * (size - octets.bytesize) if size > octets.bytesize
      [bits].pack('C') + octets.byteslice(0, size)
    rescue ArgumentError => e
      raise ArgumentError, "prefix #{text.inspect}: #{e.message}"
    end

    # Destinations from octets, as many as fill them. nil when the octets
    # do not hold whole destinations of this family: a bit count past the
    # address's size, or a destination cut short. Its address is shown
    # with the bits past its prefix as they came.
    def decode_destinations(octets, family)
      size = family == 4 ? 4 : 16
      out = []
      at = 0
      while at < octets.bytesize
        bits = octets.getbyte(at)
        n = destination_size(bits, family)
        return nil if bits > size * 8 || n > size || at + 1 + n > octets.bytesize

        out << "#{address(octets.byteslice(at + 1, n) + ("\0".b * (size - n)))}/#{bits}"
        at += 1 + n
      end
      out.empty? ? nil : out
    end

    # The standard ones' complement of the ones' complement sum, RFC 7868
    # 6.5, as IP's.
    def checksum(octets)
      octets += "\0".b if octets.bytesize.odd?
      sum = octets.unpack('n*').sum
      sum = (sum & 0xffff) + (sum >> 16) while sum > 0xffff
      ~sum & 0xffff
    end
  end
end
