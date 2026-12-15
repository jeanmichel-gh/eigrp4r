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
require 'eigrp/daemon/set_lines'

# eigrp4rd's file as set lines: bgp4rd's grammar on a file without lists
# of mappings.
class SetLines_Test < Test::Unit::TestCase
  S = EIGRP::Daemon::SetLines

  FILE = { 'as' => 100, 'k' => [1, 0, 1, 0, 0, 0], 'hello_interval' => 0.5, 'socket' => '@a b',
           'interfaces' => { 'e0' => { 'address' => '10.0.12.1/24', 'passive' => false },
                             'lo' => { 'address' => '192.0.2.1/32', 'passive' => true } } }.freeze

  def test_lines_and_back
    lines = S.to_set(FILE)
    assert_equal ['set as 100', 'set k 1', 'set k 0', 'set k 1', 'set k 0', 'set k 0', 'set k 0',
                  'set hello_interval 0.5', 'set socket "@a b"', 'set interfaces e0 address 10.0.12.1/24',
                  'set interfaces e0 passive false', 'set interfaces lo address 192.0.2.1/32',
                  'set interfaces lo passive true'], lines
    assert_equal FILE, S.from_set(lines)
    assert_empty S.compare(FILE, S.from_set(lines)), 'a file read back from its lines has no change'
  end

  def test_types_from_tokens
    t = S.from_set(['set a 7', 'set b 1.5', 'set c true', 'set d x', 'set e "7"', 'set f {}', 'set g []', 'set h ""'])
    assert_equal({ 'a' => 7, 'b' => 1.5, 'c' => true, 'd' => 'x', 'e' => '7', 'f' => {}, 'g' => [], 'h' => '' }, t)
    assert_equal ['set e "7"', 'set h ""'], S.to_set('e' => '7', 'h' => ''), 'a String that reads as another type is quoted'
  end

  def test_load_on_top
    t = S.apply(FILE, ['set hello_interval 2 # faster', '', 'delete interfaces lo', 'set interfaces e0 delay 20'])
    assert_equal [2, %w[e0], 20], [t['hello_interval'], t['interfaces'].keys, t['interfaces']['e0']['delay']]
    assert_equal 0.5, FILE['hello_interval'], 'the tree given is not touched'
  end

  def test_the_first_set_replaces_and_the_rest_collect
    t = S.apply(FILE, ['set k 2', 'set k 0', 'set k 2', 'set k 0', 'set k 0', 'set k 0'])
    assert_equal [2, 0, 2, 0, 0, 0], t['k']
    assert_equal 7, S.apply(FILE, ['set as 7'])['as']
  end

  def test_compare
    c = S.apply(FILE, ['set hello_interval 2', 'delete interfaces lo', 'set interfaces e0 delay 20',
                       'set k 2', 'set k 0', 'set k 2', 'set k 0', 'set k 0', 'set k 0'])
    lines = S.compare(FILE, c)
    assert_equal ['delete k', 'set k 2', 'set k 0', 'set k 2', 'set k 0', 'set k 0', 'set k 0', 'set hello_interval 2',
                  'delete interfaces lo', 'set interfaces e0 delay 20'], lines
    assert_empty S.compare(S.apply(FILE, lines), c), 'its lines loaded back give the candidate'
  end

  def test_refusals
    { ['sett as 1'] => 'line 1: "sett" is not set or delete: "sett as 1"',
      ['set as'] => 'line 1: set needs a path and a value: "set as"',
      ['delete'] => 'line 1: delete needs a path: "delete"',
      ['set x "y'] => 'line 1: a quote is not closed: "set x \\"y"',
      ['set as 1', 'set as e0 x'] => 'line 2: as holds a value, not a mapping' }.each do |lines, message|
      e = assert_raise(S::Error) { S.from_set(lines) }
      assert_equal message, e.message
    end
    e = assert_raise(S::Error) { S.to_set('k' => [[1]]) }
    assert_equal 'k is a list of values, so it cannot hold a Array', e.message
  end
end
