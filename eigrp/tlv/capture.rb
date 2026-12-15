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

module EIGRP
  module TLV
    # Each TLV class's value as fields with their offsets, for
    # Base#to_capture: the layouts of generic.rb and route.rb, read off
    # the object, so what is shown is what encode writes. +at+ is the
    # value's first octet in the frame.

    class Parameter
      private

      def capture_value(at)
        @k.each_with_index.map { |k, i| f("K#{i + 1}", at + i, 1, k, k.to_s) } +
          [f('hold time', at + 6, 2, @hold_time, "#{@hold_time} s#{', goodbye' if goodbye?}")]
      end
    end

    class Authentication
      private

      def capture_value(at)
        [f('auth type', at, 2, @auth_type, "#{@auth_type} #{auth_type}"),
         f('auth length', at + 2, 2, auth_length, auth_length.to_s),
         f('key ID', at + 4, 4, @key_id, @key_id.to_s), f('key sequence', at + 8, 4, @key_sequence, @key_sequence.to_s),
         f('pad', at + 12, @pad.bytesize, Capture.hex(@pad)),
         f('digest', at + 12 + @pad.bytesize, @digest.bytesize, Capture.hex(@digest))]
      end
    end

    class Sequence
      private

      def capture_value(at)
        @addresses.map do |a|
          octets = a.is_a?(Hash) ? a[:octets] : Codec.address_octets('address', a, a.include?(':') ? 6 : 4)
          text = a.is_a?(Hash) ? Capture.hex(octets) : a
          field = f('address', at, 1 + octets.bytesize, nil, text,
                    children: [f('address length', at, 1, octets.bytesize, octets.bytesize.to_s),
                               f('address', at + 1, octets.bytesize, Capture.hex(octets), text)])
          at += 1 + octets.bytesize
          field
        end
      end
    end

    class SoftwareVersion
      private

      def capture_value(at)
        [f('vendor version', at, 2, nil, "#{@vendor_major}.#{@vendor_minor}",
           children: [f('major', at, 1, @vendor_major, @vendor_major.to_s), f('minor', at + 1, 1, @vendor_minor, @vendor_minor.to_s)]),
         f('EIGRP version', at + 2, 2, nil, "#{@eigrp_major}.#{@eigrp_minor}",
           children: [f('major', at + 2, 1, @eigrp_major, @eigrp_major.to_s), f('minor', at + 3, 1, @eigrp_minor, @eigrp_minor.to_s)])]
      end
    end

    class MulticastSequence
      private

      def capture_value(at) = [f('sequence', at, 4, @sequence, @sequence.to_s)]
    end

    class TidList
      private

      def capture_value(at)
        [f('flags', at, 2, @flags, format('0x%04x', @flags)), f('TID length', at + 2, 2, tid_length, tid_length.to_s)] +
          @tids.each_with_index.map { |t, i| f('TID', at + 4 + (2 * i), 2, t, t.to_s) }
      end
    end

    class Community
      private

      def capture_value(at)
        n = family == 4 ? 4 : 16
        [f('destination', at, n, Capture.hex(Codec.address_octets('destination', @destination, family)), @destination),
         f('reserved', at + n, 2, @reserved, @reserved.to_s),
         f('community length', at + n + 2, 2, community_length, community_length.to_s)] +
          @communities.each_with_index.map do |c, i|
            o = at + n + 4 + (8 * i)
            f('community', o, 8, nil, format('%04x:%012x', c[:type], c[:value]),
              children: [f('type', o, 2, c[:type], format('0x%04x', c[:type])),
                         f('value', o + 2, 6, c[:value], format('0x%012x', c[:value]))])
          end
      end
    end

    class Route
      private

      # The fields of +list+ ([name, size, default], wire order) from +at+;
      # answers them and where they end.
      def capture_fields(list, at)
        out = list.map do |name, size, _|
          n = Layout.width(size, family)
          v = field(name)
          shown = Layout.show(name, v)
          field = if size.is_a?(Integer)
                    f(name.to_s.tr('_', ' '), at, n, v, shown.is_a?(Array) ? (shown.empty? ? 'none' : shown.join(', ')) : shown.to_s)
                  else
                    f(name.to_s.tr('_', ' '), at, n, Capture.hex(Layout.pack(v, size, family)), v)
                  end
          at += n
          field
        end
        [out, at]
      end

      def capture_destinations(at)
        @prefixes.map do |prefix|
          octets = Codec.encode_destination(prefix, family)
          field = f('destination', at, octets.bytesize, nil, prefix,
                    children: [f('prefix length', at, 1, octets.getbyte(0), octets.getbyte(0).to_s),
                               f('prefix', at + 1, octets.bytesize - 1, Capture.hex(octets.byteslice(1..)))])
          at += octets.bytesize
          field
        end
      end
    end

    class Classic
      private

      def capture_value(at)
        kids, at = capture_fields(spec, at)
        kids + capture_destinations(at)
      end
    end

    class Multiprotocol
      private

      def capture_value(at)
        head, at = capture_fields(HEAD, at)
        offset_field = f('offset', at, 1, offset, "#{offset} 16-bit words of extended attributes")
        wide, at = capture_fields(WIDE, at + 1)
        ext = @extended.empty? ? [] : [f('extended attributes', at, @extended.bytesize, Capture.hex(@extended))]
        tail, at = capture_fields([NEXT_HOP] + (self.class::EXTERNAL ? EXTERIOR : []), at + @extended.bytesize)
        head + [offset_field] + wide + ext + tail + capture_destinations(at)
      end
    end
  end
end
