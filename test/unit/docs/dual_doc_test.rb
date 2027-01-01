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

# docs/dual.md names the transitions' methods and the events: each must
# be in the code.
class DualDoc_Test < Test::Unit::TestCase
  DOC = File.read(File.expand_path('../../../docs/dual.md', __dir__))

  def test_every_transition_is_a_method
    rows = DOC.scan(/^\| \((\d+)\) \| `(\w+)` \|/)
    assert_equal (1..16).map(&:to_s), rows.map(&:first)
    rows.each do |n, name|
      assert EIGRP::Dual.private_method_defined?(name), "(#{n}) #{name}"
      body = File.read(File.expand_path('../../../eigrp/dual.rb', __dir__))[/def #{name}\b.*?\n    end\n/m]
      assert_match(/\b#{n}\b/, body, "#{name} emits (#{n})") unless body.include?('go_passive') && body.include?(n)
    end
  end

  def test_every_event_is_named
    events = DOC[/^## Events\n.*?(?=\n## )/m].scan(/^\| `(\w+)\(([^)]*)\)`/)
    assert_equal %w[Send Install Transition Stuck], events.map(&:first)
    events.each do |name, fields|
      assert_equal EIGRP::Dual.const_get(name).members.map(&:to_s), fields.split(', ')
    end
  end
end
