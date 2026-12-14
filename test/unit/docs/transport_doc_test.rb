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
require 'eigrp4r'

# docs/transport.md's tables of events, reasons and settings, held to
# EIGRP::Transport.
class TransportDoc_Test < Test::Unit::TestCase
  DOC = File.read(File.expand_path('../../../docs/transport.md', __dir__))
  SOURCE = File.read(File.expand_path('../../../eigrp/transport.rb', __dir__))

  def section(title)
    DOC[/^## #{title}\n.*?(?=\n## |\z)/m] or flunk("no section #{title}")
  end

  # Each event the table names is a Struct of Transport, with its fields
  # in order. A field shown as a value (`:unknown_neighbor`) stands for
  # its member; "..." for the rest.
  def test_events
    rows = section('Events').scan(/^\| `(\w+)\(([^)]*)\)`/)
    structs = EIGRP::Transport.constants.map { EIGRP::Transport.const_get(_1) }
                              .select { _1.is_a?(Class) && _1 < Struct }
    assert_equal structs.map { _1.name.split('::').last }.sort, rows.map(&:first).sort
    rows.each do |name, fields|
      listed = fields.split(', ')
      members = EIGRP::Transport.const_get(name).members.map(&:to_s)
      assert_equal members.size, listed.size, name unless listed.last == '...'
      listed.each_with_index do |field, i|
        assert_equal members[i], field, name unless field.start_with?(':') || field == '...'
      end
    end
  end

  # The reasons NeighborDown is given in the code are the ones listed.
  def test_neighbor_down_reasons
    row = section('Events')[/^\| `NeighborDown.*$/]
    listed = row.scan(/`:(\w+)`/).flatten.sort
    assert_equal SOURCE.scan(/\bdown\(nb, :(\w+)\)/).flatten.uniq.sort, listed
  end

  def test_settings
    rows = section('Settings').scan(/^\| `([^|]+)` \| ([^|]+) \|/)
    listed = rows.flat_map do |names, defaults|
      names.split(', ').map { _1.delete('`') }.zip(defaults.split(', ').map { _1.to_f })
    end
    assert_equal EIGRP::Transport::SETTINGS.transform_values(&:to_f), listed.to_h.transform_keys(&:to_sym)
  end
end
