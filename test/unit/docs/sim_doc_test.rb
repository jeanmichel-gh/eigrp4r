#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of EIGRP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

require 'test/unit'
require 'eigrp/sim/http'

class SimDoc_Test < Test::Unit::TestCase
  include EIGRP::Sim

  DOC = File.read(File.expand_path('../../../docs/sim.md', __dir__))

  def rows = DOC.scan(/^\| `(GET|POST) (\/api\/\w+)(?:\?since=N)?` \|\s*([^|]*?)\s*\| [^|]+ \|$/)

  def test_every_path_and_what_it_takes
    posts = rows.select { _1[0] == 'POST' }
    assert_equal Http::ACTIONS.keys.sort, posts.map { _1[1] }.sort
    posts.each do |_, path, takes|
      assert_equal Injector::ACTIONS.fetch(Http::ACTIONS[path]).sort, takes.scan(/`(\w+)`/).flatten.sort, path
    end
    assert_equal Http::READS.keys.sort, rows.select { _1[0] == 'GET' }.map { _1[1] }.sort
  end

  def test_the_header_and_the_address
    assert_include DOC, "`X-EIGRP4R: #{Http::HEADER_VALUE}`"
    assert_include DOC, "`#{Http::DEFAULT_BIND}:#{Http::DEFAULT_PORT}`"
  end
end
