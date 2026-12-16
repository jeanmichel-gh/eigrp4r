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
require_relative '../../interop/fault_matrix'

# docs/fault-matrix.md, rendered from docs/fault-matrix.json by the two
# runs as root (test/interop/fault_matrix_test.rb, eigrp4rd's column, and
# fault_matrix_frr_test.rb, FRR's), held here to the catalog, the
# behaviours and FaultMatrix's judgment, on every run.
class FaultMatrixDoc_Test < Test::Unit::TestCase
  DOC = File.read(File.expand_path('../../../docs/fault-matrix.md', __dir__))

  def table(heading)
    part = heading ? DOC[/^## #{heading}\n.*?(?=\n## |\z)/m] : DOC[/\A.*?(?=\n## )/m]
    part.lines.grep(/\A\| `/).to_h { |l| [l[/\A\| `([^`]+)`/, 1], l.split(' | ').map(&:strip)] }
  end

  def test_a_row_for_every_entry_with_what_the_rfc_expects
    rows = table(nil)
    assert_equal EIGRP::Fault.names.map(&:to_s), rows.keys
    EIGRP::Fault.names.each do |n|
      section = EIGRP::Fault.rfc(n).sub('RFC 7868 ', '')
      assert_equal [EIGRP::Fault.description(n), "#{EIGRP::Fault.expect(n)} (#{section})"], rows[n.to_s][1, 2], n.to_s
    end
  end

  def test_a_row_for_every_behaviour
    rows = table('Behaviours')
    assert_equal EIGRP::Behaviour::SCRIPTS.keys.map(&:to_s), rows.keys
    EIGRP::Behaviour::SCRIPTS.each do |name, (does, expect, section)|
      assert_equal [does, "#{expect} (#{section})"], rows[name.to_s][1, 2], name.to_s
    end
  end

  # A cell is bold exactly where FaultMatrix judges it against the RFC.
  # In eigrp4rd's column, only on an entry KNOWN explains; FRR's column
  # records, and holds FRR to nothing.
  def test_bold_only_where_the_rfc_is_not_met_and_known
    table(nil).each do |name, cells|
      expect = EIGRP::Fault.expect(name.to_sym)
      cells[3..].map { _1.delete_suffix(' |') }.each_with_index do |cell, i|
        bold = cell.start_with?('**')
        outcome = bold ? cell[/\A\*\*(.*?)\*\*/, 1] : cell
        next if outcome.start_with?('not run')

        assert_equal FaultMatrix.agrees?(expect, outcome) == false, bold, "#{name}, column #{i}"
        next unless i.zero? && bold

        assert_include FaultMatrix::KNOWN.keys, name.to_sym, "eigrp4rd differs from the RFC on #{name}, and nothing says why"
      end
    end
  end

  def test_two_receivers_each_from_its_run
    assert_equal ['eigrp4rd', 'FRR |'], DOC[/^\| Case .*$/].split(' | ')[3..]
    assert_match(/^- eigrp4rd: `test\/interop\/fault_matrix_test.rb` on \d{4}-\d\d-\d\d, Linux \S+,/, DOC)
    assert_match(/^- FRR: `test\/interop\/fault_matrix_frr_test.rb` on \d{4}-\d\d-\d\d, Linux \S+, (FRR|eigrpd|quay)/, DOC)
  end

  # The document is what docs/fault-matrix.json renders to: neither is
  # edited by hand.
  def test_the_document_is_the_store_rendered
    assert_equal FaultMatrix.render(FaultMatrix.load), DOC
  end

  def test_the_judgment
    assert FaultMatrix.agrees?(:discard, 'went down: hold_time_expired')
    refute FaultMatrix.agrees?(:discard, 'kept up')
    assert FaultMatrix.agrees?(:drop, 'route not taken; not acknowledged')
    refute FaultMatrix.agrees?(:drop, 'route not taken; acknowledged')
    refute FaultMatrix.agrees?(:discard, 'route taken; not acknowledged')
    assert FaultMatrix.agrees?(:discard_and_ack, 'route taken; acknowledged again')
    refute FaultMatrix.agrees?(:discard_and_ack, 'route taken; not acknowledged')
    assert FaultMatrix.agrees?(:no_adjacency, 'went down: k_value_mismatch')
    assert_nil FaultMatrix.agrees?(:record, 'route taken; acknowledged')
  end
end
