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
require 'eigrp/packet'
require_relative 'to_hash_catalog'

class ToHashCatalog_Test < Test::Unit::TestCase
  include EIGRP

  # Every class that encodes a packet or a TLV.
  def self.codec_classes
    [Packet] + ObjectSpace.each_object(Class).select { |c| c < TLV::Base && c.subclasses.empty? }
  end

  def build(klass, from)
    klass == Packet ? Packet.new(from) : TLV.new(from)
  end

  def test_each_entry_round_trips_through_its_hash_and_its_octets
    ToHashCatalog::ENTRIES.each do |klass, hash|
      object = build(klass, hash)
      assert_instance_of klass, object, hash.inspect
      assert_equal hash, object.to_hash, klass.name
      assert_equal hash, build(klass, object.encode).to_hash, "#{klass.name} from the wire"
      assert_equal object.encode, build(klass, object.encode).encode, "#{klass.name}'s octets"
    end
  end

  # routescope docs/design/protocol-conventions.md, part 1, as bgp4r and
  # bfd4r: every codec class has encode, parse (from its octets), to_hash,
  # to_s and to_shex, is built four ways, and has no to_json.
  def test_every_codec_class_follows_the_conventions
    ToHashCatalog::ENTRIES.map(&:first).uniq.each do |klass|
      %i[encode to_hash to_s to_shex].each do |m|
        assert klass.method_defined?(m) && klass.instance_method(m).owner.name.to_s.start_with?('EIGRP'),
               "#{klass.name}##{m}"
      end
      # Unknown is what TLV.parse makes of octets no class can parse.
      assert klass.private_method_defined?(:parse), "#{klass.name}#parse" unless klass == TLV::Unknown
      assert_false klass.instance_method(:to_json).owner.name.to_s.start_with?('EIGRP'), "#{klass.name}#to_json" \
        if klass.method_defined?(:to_json)
    end
  end

  # The four ways in: field values, a hash, its wire bytes, another
  # instance. All four give the same octets.
  def test_every_entry_is_built_four_ways
    ToHashCatalog::ENTRIES.each do |klass, hash|
      fields = klass == TLV::Unknown ? hash : hash.reject { |k, _| k == :type }
      from_hash = klass.new(hash)
      ways = [klass.new(**fields), from_hash, klass.new(from_hash.encode), klass.new(from_hash)]
      assert_equal [from_hash.encode] * 4, ways.map(&:encode), klass.name
    end
  end

  def test_every_codec_class_has_an_entry
    assert_equal 16, self.class.codec_classes.size, 'discovery found the sixteen classes'
    assert_equal self.class.codec_classes.map(&:name).sort, ToHashCatalog::ENTRIES.map { _1[0].name }.uniq.sort
  end
end
