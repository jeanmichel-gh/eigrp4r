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
require_relative 'pair'

# config.* and SIGHUP on two eigrp4rd in network namespaces: a commit
# through eigrp4r-cli makes a link's cost and the kernel metric live
# with no neighbor reset; a HUP reloads the file, and one that needs a
# restart is refused with the running file kept. Root; EIGRP4R_REQUIRE_FRR
# makes a run that cannot fail.
class Config_Interop_Test < Test::Unit::TestCase
  ADDR = Pair::ADDR
  LOOP = Pair::LOOP

  def setup
    if (why = Pair.missing)
      flunk "EIGRP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['EIGRP4R_REQUIRE_FRR']
      omit(why)
    end
    @pair = Pair.new('cf')
  end

  def teardown = @pair&.close

  def cd(p) = p.cli(:a, 'show.topology', "prefix=#{LOOP[:b]}")&.first&.dig('paths', 0, 'cd')

  def test_commit_and_sighup
    p = @pair
    %i[a b].each { p.start(_1) }
    assert p.wait_for(20) { cd(p) == 30_720 }, p.log(:a)
    uptime = p.cli(:a, 'show.neighbors').first['uptime']

    lines = JSON.generate('lines' => ['set interfaces e0 delay 20', 'set kernel_metric 70'])
    assert_equal({ 'errors' => [] }, p.cli(:a, 'config.load', lines))
    assert_equal ['set interfaces e0 delay 20', 'set kernel_metric 70'], p.cli(:a, 'config.compare')
    done = p.cli(:a, 'config.commit', 'comment=slower')
    assert_equal [true, []], done.values_at('ok', 'warnings')
    assert_equal 33_280, cd(p)
    assert_equal ["192.0.2.2 via #{ADDR[:b]} dev e0 metric 70"], p.routes(:a, 'proto', '192')
    assert_operator p.cli(:a, 'show.neighbors').first['uptime'], :>=, uptime, 'no neighbor reset'
    refute_match(/down/, p.log(:b))

    # A HUP: the file read again, as config.replace and config.commit.
    p.file(:a, 'hello_interval' => 2)
    Process.kill('HUP', p.pid(:a))
    assert p.wait_for(5) { p.cli(:a, 'show.configuration', 'format=set')&.include?("set hello_interval 2\n") }, p.log(:a)
    assert_equal %w[SIGHUP slower], p.cli(:a, 'config.history').map { _1['comment'] }
    assert_match(/reload: \d+ change/, p.log(:a))
    assert_equal ["192.0.2.2 via #{ADDR[:b]} dev e0 metric 90"], p.routes(:a, 'proto', '192'),
                 'the file has no kernel_metric: back to 90'

    # One that needs a restart is refused; the running file stays.
    p.file(:a, 'hello_interval' => 2, 'interfaces' => { 'e9' => { 'address' => '10.0.99.1/24' } })
    Process.kill('HUP', p.pid(:a))
    assert p.wait_for(5) { p.log(:a).include?('reload refused') }, p.log(:a)
    assert_match(/reload refused, the running file stays: interface e9 added: the raw sockets/, p.log(:a))
    assert_not_include p.cli(:a, 'show.configuration'), 'e9'
    assert p.cli(:a, 'show.neighbors').first['state'] == 'up'
  end
end
