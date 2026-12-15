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

require 'json'
require 'open3'
require 'tmpdir'
require 'fileutils'
require 'rbconfig'

# Two network namespaces on a veth pair, each with a loopback /32, for
# eigrp4rd: A is 10.0.12.1 and 192.0.2.1, B 10.0.12.2 and 192.0.2.2.
# Root. daemon_test.rb and kernel_test.rb run on it.
class Pair
  ROOT = File.expand_path('../..', __dir__)
  EXE = File.join(ROOT, 'exe')
  ADDR = { a: '10.0.12.1', b: '10.0.12.2' }.freeze
  LOOP = { a: '192.0.2.1/32', b: '192.0.2.2/32' }.freeze

  # Why the tier cannot run here, or nil.
  def self.missing
    return 'needs root, for network namespaces' unless Process.uid.zero?

    'needs iproute2' unless system('which ip > /dev/null')
  end

  attr_reader :dir, :ns

  def initialize(name)
    @name = name
    @ns = { a: "eigrp4r-#{name}-a", b: "eigrp4r-#{name}-b" }
    @dir = Dir.mktmpdir("eigrp4r-#{name}")
    @pids = {}
    cleanup
    @ns.each_value { sh "ip netns add #{_1}" }
    sh "ip link add e0 netns #{@ns[:a]} type veth peer e0 netns #{@ns[:b]}"
    @ns.each do |r, ns|
      sh "ip -n #{ns} addr add #{ADDR[r]}/24 dev e0"
      sh "ip -n #{ns} addr add #{LOOP[r]} dev lo"
      sh "ip -n #{ns} link set e0 up"
      sh "ip -n #{ns} link set lo up"
    end
  end

  def close
    @pids.each_value { Process.kill('KILL', _1) rescue nil }
    @pids.each_value { Process.wait(_1) rescue nil }
    cleanup
    FileUtils.rm_rf(@dir)
  end

  # eigrp4rd's file for +r+, with more interfaces or keys.
  def file(r, interfaces: {}, **more)
    path = File.join(@dir, "#{r}.yml")
    File.write(path, JSON.generate({ 'as' => 100, 'hello_interval' => 1, 'hold_time' => 3, 'socket' => socket(r),
                                     'interfaces' => { 'e0' => { 'address' => "#{ADDR[r]}/24" },
                                                       'lo' => { 'address' => LOOP[r], 'passive' => true } }
                                                     .merge(interfaces) }.merge(more)))
    path
  end

  def socket(r) = "@eigrp4rd-#{@name}-#{r}"

  def start(r, **file_options)
    path = file(r, **file_options)
    @pids[r] = spawn('ip', 'netns', 'exec', @ns[r], RbConfig.ruby, File.join(EXE, 'eigrp4rd'), '-f', path,
                     '--log', File.join(@dir, "#{r}.log"), err: File.join(@dir, "#{r}.err"))
  end

  # TERM, as a person stops it; waits for it to exit.
  def stop(r)
    pid = @pids.delete(r) or return
    Process.kill('TERM', pid)
    Process.wait(pid)
  end

  def pid(r) = @pids.fetch(r)

  def log(r) = File.read(File.join(@dir, "#{r}.log")) rescue ''

  def cli(r, *args)
    out, status = Open3.capture2e('ip', 'netns', 'exec', @ns[r], RbConfig.ruby, File.join(EXE, 'eigrp4r-cli'),
                                  '-s', socket(r), *args)
    status.success? ? JSON.parse(out) : nil
  end

  def exec(r, cmd) = sh("ip netns exec #{@ns[r]} #{cmd}")

  # `ip route` in +r+'s namespace, its lines.
  def routes(r, *args) = Open3.capture2('ip', '-n', @ns[r], 'route', 'show', *args).first.lines.map(&:strip)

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

    out
  end

  private

  def cleanup
    @ns.each_value { system("ip netns del #{_1} 2>/dev/null") }
  end
end
