#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of EIGRP4R.
# SPDX-License-Identifier: BSD-2-Clause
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
