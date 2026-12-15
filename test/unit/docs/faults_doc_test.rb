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

# docs/faults.md's catalog and behaviours, held to EIGRP::Fault and
# EIGRP::Behaviour.
class FaultsDoc_Test < Test::Unit::TestCase
  DOC = File.read(File.expand_path('../../../docs/faults.md', __dir__))

  def test_the_catalog
    rows = DOC.scan(/^\| `(\w+)` \| ([^|]+) \| [^|]+ \| `:(\w+)` \| ([^|]+) \|$/)
    assert_equal EIGRP::Fault.names, rows.map { _1[0].to_sym }
    rows.each do |name, description, expect, section|
      name = name.to_sym
      assert_equal EIGRP::Fault.description(name), description, name
      assert_equal EIGRP::Fault.expect(name), expect.to_sym, name
      assert_equal EIGRP::Fault.rfc(name), "RFC 7868 #{section}", name
    end
  end

  def test_the_behaviours
    table = DOC[/^## Behaviours\n.*?(?=\n## )/m]
    rows = table.scan(/^\| `(\w+)` \| ([^|]+) \| ([^|]+) \| ([^|]+) \|$/)
    assert_equal EIGRP::Behaviour::SCRIPTS.keys, rows.map { _1[0].to_sym }
    rows.each { |name, *rest| assert_equal EIGRP::Behaviour::SCRIPTS[name.to_sym], rest, name }
  end
end
