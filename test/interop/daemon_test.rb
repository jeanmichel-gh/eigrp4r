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
require 'tmpdir'
require 'fileutils'
require 'rbconfig'

# Two eigrp4rd, each in a network namespace of its own, on a veth pair,
# each with a loopback /32: the adjacency, the routes, clear.neighbors,
# the goodbye on TERM, and one eigrp4rd per namespace. Root, as the
# interop tier; EIGRP4R_REQUIRE_FRR makes a run that cannot fail.
class Daemon_Interop_Test < Test::Unit::TestCase
  ROOT = File.expand_path('../..', __dir__)
  EXE = File.join(ROOT, 'exe')
  NS = { a: 'eigrp4r-dm-a', b: 'eigrp4r-dm-b' }.freeze
  ADDR = { a: '10.0.12.1', b: '10.0.12.2' }.freeze
  LOOP = { a: '192.0.2.1/32', b: '192.0.2.2/32' }.freeze

  def setup
    why = ('needs root, for network namespaces' unless Process.uid.zero?) ||
          ('needs iproute2' unless system('which ip > /dev/null'))
    if why
      flunk "EIGRP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['EIGRP4R_REQUIRE_FRR']
      omit(why)
    end
    @dir = Dir.mktmpdir('eigrp4r-dm')
    @pids = {}
    cleanup
    NS.each_value { sh "ip netns add #{_1}" }
    sh "ip link add e0 netns #{NS[:a]} type veth peer e0 netns #{NS[:b]}"
    NS.each do |r, ns|
      sh "ip -n #{ns} addr add #{ADDR[r]}/24 dev e0"
      sh "ip -n #{ns} addr add #{LOOP[r]} dev lo"
      sh "ip -n #{ns} link set e0 up"
      sh "ip -n #{ns} link set lo up"
    end
  end

  def teardown
    return unless @dir

    @pids.each_value { Process.kill('KILL', _1) rescue nil }
    @pids.each_value { Process.wait(_1) rescue nil }
    cleanup
    FileUtils.rm_rf(@dir)
  end

  def test_two_eigrp4rd
    NS.each_key { start(_1) }
    up = wait_for(20) { cli(:a, 'show.neighbors')&.find { _1['state'] == 'up' } }
    assert up, "no neighbor: #{log(:a)}"
    assert_equal({ 'address' => ADDR[:b], 'interface' => 'e0' }, up.slice('address', 'interface'))
    route = wait_for(10) { cli(:a, 'show.routes')&.find { _1['prefix'] == LOOP[:b] } }
    assert_equal [{ 'via' => ADDR[:b], 'interface' => 'e0' }], route&.fetch('next_hops'), log(:a)
    t = cli(:b, 'show.topology', "prefix=#{LOOP[:a]}").first
    assert_equal [30_720, [ADDR[:a]]], [t['fd'], t['successors']]

    second, status = Open3.capture2e('ip', 'netns', 'exec', NS[:a], RbConfig.ruby, File.join(EXE, 'eigrp4rd'),
                                     '-f', file(:a))
    assert_equal 1, status.exitstatus
    assert_match(/has an eigrp4rd already/, second)

    assert_equal({ 'cleared' => [ADDR[:b]] }, cli(:a, 'clear.neighbors', "address=#{ADDR[:b]}"))
    assert wait_for(20) { cli(:a, 'show.neighbors')&.any? { _1['state'] == 'up' } }, 'it came back'

    Process.kill('TERM', @pids.delete(:a).tap { Process.detach(_1) })
    gone = wait_for(5) { cli(:b, 'show.neighbors')&.empty? && cli(:b, 'show.routes')&.empty? }
    assert gone, "B still has A: #{cli(:b, 'show.neighbors')}"
    assert_match(/#{ADDR[:a]} on e0 down: goodbye/, log(:b))
  end

  private

  def file(r)
    path = File.join(@dir, "#{r}.yml")
    File.write(path, JSON.generate('as' => 100, 'hello_interval' => 1, 'hold_time' => 3, 'socket' => "@eigrp4rd-dm-#{r}",
                                   'interfaces' => { 'e0' => { 'address' => "#{ADDR[r]}/24" },
                                                     'lo' => { 'address' => LOOP[r], 'passive' => true } }))
    path
  end

  def start(r)
    @pids[r] = spawn('ip', 'netns', 'exec', NS[r], RbConfig.ruby, File.join(EXE, 'eigrp4rd'), '-f', file(r),
                     '--log', File.join(@dir, "#{r}.log"), err: File.join(@dir, "#{r}.err"))
  end

  def log(r) = File.read(File.join(@dir, "#{r}.log")) rescue ''

  def cli(r, *args)
    out, status = Open3.capture2e('ip', 'netns', 'exec', NS[r], RbConfig.ruby, File.join(EXE, 'eigrp4r-cli'),
                                  '-s', "@eigrp4rd-dm-#{r}", *args)
    status.success? ? JSON.parse(out) : nil
  end

  def wait_for(seconds)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
    loop do
      v = yield
      return v if v
      return nil if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

      sleep 0.2
    end
  end

  def sh(cmd)
    out, status = Open3.capture2e(cmd)
    raise "#{cmd}: #{out}" unless status.success?
  end

  def cleanup
    NS.each_value { system("ip netns del #{_1} 2>/dev/null") }
  end
end
