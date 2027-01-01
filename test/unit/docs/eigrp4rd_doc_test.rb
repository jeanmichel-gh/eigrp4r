#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of EIGRP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'eigrp/daemon/config'
require 'eigrp/daemon/api'
require 'eigrp/daemon/events'

# docs/eigrp4rd.md held to the code: the file's keys and defaults, the
# API's methods and the event kinds.
class Eigrp4rdDoc_Test < Test::Unit::TestCase
  include EIGRP::Daemon

  DOC = File.read(File.expand_path('../../../docs/eigrp4rd.md', __dir__))

  def section(title)
    DOC[/^## #{title}\n.*?(?=\n## |\z)/m] or flunk("no section #{title}")
  end

  def tables(title)
    section(title).split(/\n\n/).select { _1.start_with?('|') }.map { _1.scan(/^\| `([^`]+)` \|([^|]*)\|/) }
  end

  def test_the_files_keys_and_defaults
    top, interface = tables('The file')
    assert_equal Config::TOP.sort, top.map(&:first).sort
    assert_equal Config::INTERFACE.sort, interface.map(&:first).sort
    c = Config.new('as' => 1, 'interfaces' => { 'e' => { 'address' => '10.0.0.1/24' } }).to_hash
    top.each do |key, default|
      next if default.strip == 'needed'

      assert_equal c[key.to_sym].to_s, default.strip.delete('`'), key
    end
    i = c[:interfaces]['e']
    interface.each do |key, default|
      next if default.strip == 'needed'

      assert_equal i[key.to_sym].to_s, default.strip == 'none' ? '' : default.strip, key
    end
  end

  def test_the_later_keys_are_named
    Config::LATER.each_key { assert_include section('The file'), "`#{_1}`" }
  end

  def test_the_methods
    assert_equal Api.names, tables('Its API').first.map(&:first).sort
  end

  def test_the_event_kinds
    assert_equal Events::KINDS.map(&:to_s), tables('Events').first.map(&:first)
  end
end
