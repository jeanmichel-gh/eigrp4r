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

# Holds a packet capture's fields to the octets they describe
# (EIGRP::Capture), as bfd4r's test/support/capture_check.rb: every field without children reads its value from its
# offset, length and mask, and every bit of the packet belongs to exactly
# one such field.
module CaptureCheck
  def leaves(field)
    field[:children] ? field[:children].flat_map { leaves(_1) } : [field]
  end

  # octets: the wire bytes the field describes, which start offset octets
  # into the frame.
  def assert_capture_reads(octets, field, offset = 0)
    assert_equal [offset, octets.bytesize], [field[:offset], field[:length]], field[:name]
    owned = Array.new(octets.bytesize, 0)
    leaves(field).each do |leaf|
      at = leaf[:offset] - offset
      bytes = octets.byteslice(at, leaf[:length])
      assert_equal leaf[:length], bytes.bytesize, "#{leaf[:name]} ends inside the packet"
      mask = leaf[:mask] || ((1 << (8 * leaf[:length])) - 1)
      case leaf[:value]
      when Integer
        whole = bytes.unpack1('H*').to_i(16)
        shift = mask.to_s(2).reverse.index('1')
        assert_equal (whole & mask) >> shift, leaf[:value], leaf[:name]
      when String
        assert_nil leaf[:mask], leaf[:name]
        assert_equal bytes.unpack1('H*'), leaf[:value], leaf[:name]
      else
        flunk "#{leaf[:name]} has no value"
      end
      leaf[:length].times do |i|
        bits = (mask >> (8 * (leaf[:length] - 1 - i))) & 0xff
        assert_equal 0, owned[at + i] & bits, "#{leaf[:name]} overlaps another field at octet #{at + i}"
        owned[at + i] |= bits
      end
    end
    assert_equal [0xff] * octets.bytesize, owned, 'every bit has its field'
  end
end
