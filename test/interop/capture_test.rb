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
require 'json'
require 'open3'
require 'rbconfig'
require_relative 'pair'

# eigrp4r capture live: tcpdump on one end of the link between two
# eigrp4rd, then on any, each line an EIGRP packet dissected whole.
# Root and tcpdump; EIGRP4R_REQUIRE_FRR makes a run that cannot fail.
class Capture_Interop_Test < Test::Unit::TestCase
  EXE = File.join(Pair::EXE, 'eigrp4r')

  def setup
    why = Pair.missing || ('needs tcpdump' unless system('which tcpdump > /dev/null'))
    if why
      flunk "EIGRP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['EIGRP4R_REQUIRE_FRR']
      omit(why)
    end
    @pair = Pair.new('cp')
  end

  def teardown = @pair&.close

  def capture(*args)
    out, = Open3.capture2('timeout', '20', 'ip', 'netns', 'exec', @pair.ns[:a], RbConfig.ruby, EXE, 'capture', *args)
    out.lines.map { JSON.parse(_1) }
  end

  def test_live
    p = @pair
    %i[a b].each { p.start(_1) }
    assert p.wait_for(20) { p.cli(:a, 'show.neighbors')&.any? { _1['state'] == 'up' } }, p.log(:a)

    lines = capture('-i', 'e0', '-c', '4')
    assert_equal({ 'interface' => 'e0', 'link' => 'ethernet', 'unit' => 'frame' },
                 lines.first['capture'].slice('interface', 'link', 'unit'))
    packets = lines.drop(1).map { _1['packet'] }
    assert_equal [1, 2, 3, 4], packets.map { _1['seq'] }
    packets.each do |pk|
      assert_match(/\AEIGRP v2, opcode: Hello \(5\)/, pk['summary'])
      assert_equal %w[Ethernet IPv4 EIGRP], pk['fields'].map { _1['name'] }
      assert_empty pk['errors']
    end
    sources = packets.map { |pk| pk['fields'][1]['show'] }.uniq.sort
    assert_equal ['10.0.12.1 > 224.0.0.10', '10.0.12.2 > 224.0.0.10'], sources, 'both ends'

    lines = capture('-i', 'any', '-c', '2')
    assert_equal 'ip proto 88 or ip6 proto 88 or not (ip or ip6)', lines.first.dig('capture', 'filter')
    assert_equal [['Linux cooked capture', 'IPv4', 'EIGRP']] * 2,
                 lines.drop(1).map { |l| l['packet']['fields'].map { _1['name'] } }
  end
end
