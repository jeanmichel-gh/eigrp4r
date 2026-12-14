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
require 'fileutils'
require 'tmpdir'
require 'open3'

# Two network namespaces joined by a veth pair: our speaker
# (test/interop/speaker.rb) in one, FRR's zebra and eigrpd in the other,
# run natively as bfd4r's, ospfv2's and isis's interop tiers run FRR.
# FRR also has a dummy interface with a prefix of its own to advertise.
# Needs root, iproute2 and FRR.
#
#   lab = Lab.new('e1').start
#   lab.wait_for { lab.events.any? { _1['event'] == 'up' } }
#   lab.stop
#
# EIGRP4R_REQUIRE_FRR: fail rather than omit when the tier cannot run
# (routescope docs/design/protocol-conventions.md, part 10).
class Lab
  ROOT = File.expand_path('../..', __dir__)
  FRR = '/usr/lib/frr'
  AS = 100
  OURS = '10.0.12.1'
  PEER = '10.0.12.2'
  OUR_PREFIX = '10.8.0.0/16'
  PEER_PREFIX = '10.9.1.0/24'
  IF = 'veth0'

  # Why the tier cannot run, or nil.
  def self.missing
    return 'needs root, for network namespaces' unless Process.uid.zero?
    return 'needs iproute2' unless system('which ip > /dev/null')
    return 'needs FRR (zebra, eigrpd)' unless %w[zebra eigrpd].all? { File.executable?("#{FRR}/#{_1}") }
    return 'needs vtysh' unless system('which vtysh > /dev/null')

    'AppArmor enforces a profile for eigrpd, which denies its pid file under a pathspace: ' \
      'sudo apparmor_parser -R /etc/apparmor.d/eigrpd' if apparmor_enforced('eigrpd')
  end

  def self.apparmor_enforced(daemon)
    File.read('/sys/kernel/security/apparmor/profiles').match?(/^(#{daemon}|#{FRR}\/#{daemon}) \(enforce\)$/)
  rescue Errno::ENOENT, Errno::EACCES
    false
  end

  attr_reader :name, :dir

  def initialize(name)
    @name = name
    @ours_ns = "#{name}-ours"
    @peer_ns = "#{name}-peer"
    @dir = Dir.mktmpdir("eigrp4r-#{name}")
    @run = "/var/run/frr/#{name}"
    @etc = "/etc/frr/#{name}"
    @events = File.join(@dir, 'events.jsonl')
  end

  def start
    cleanup
    sh "ip netns add #{@ours_ns}"
    sh "ip netns add #{@peer_ns}"
    sh "ip link add #{IF} netns #{@ours_ns} type veth peer name #{IF} netns #{@peer_ns}"
    { @ours_ns => OURS, @peer_ns => PEER }.each do |ns, address|
      sh "ip -n #{ns} link set lo up"
      sh "ip -n #{ns} addr add #{address}/24 dev #{IF}"
      sh "ip -n #{ns} link set #{IF} up"
    end
    sh "ip -n #{@peer_ns} link add dummy0 type dummy"
    sh "ip -n #{@peer_ns} addr add #{PEER_PREFIX.sub('.0/', '.1/')} dev dummy0"
    sh "ip -n #{@peer_ns} link set dummy0 up"
    start_frr
    @speaker = Process.spawn('ip', 'netns', 'exec', @ours_ns, RbConfig.ruby, "#{ROOT}/test/interop/speaker.rb",
                             IF, OURS, AS.to_s, OUR_PREFIX, @events, %i[out err] => File.join(@dir, 'speaker.out'))
    self
  end

  # Our speaker says goodbye and exits.
  def stop_speaker
    return unless @speaker

    Process.kill('TERM', @speaker)
    Process.wait(@speaker)
  rescue Errno::ESRCH, Errno::ECHILD
    nil
  ensure
    @speaker = nil
  end

  def stop
    stop_speaker
  ensure
    cleanup
  end

  # Our speaker's events, one Hash each.
  def events
    File.readlines(@events).map { JSON.parse(_1) }
  rescue Errno::ENOENT
    []
  end

  def speaker_output
    File.read(File.join(@dir, 'speaker.out'))
  rescue Errno::ENOENT
    ''
  end

  def frr(cmd)
    out, = Open3.capture3('vtysh', '-N', @name, '-c', cmd)
    out
  end

  # FRR's neighbors, as `show ip eigrp neighbors` lists them.
  def frr_neighbors
    frr('show ip eigrp neighbors').scan(/^\d+\s+(\d+\.\d+\.\d+\.\d+)\s+\S+/).flatten
  end

  # The route FRR's zebra holds for +prefix+, or nil.
  def frr_route(prefix)
    JSON.parse(frr("show ip route #{prefix} json"))[prefix]&.first
  rescue JSON::ParserError
    nil
  end

  def wait_for(timeout = 30)
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
    until yield
      return false if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline

      sleep 0.2
    end
    true
  end

  def frr_logs
    Dir[File.join(@dir, 'frr-*.log')].map { "#{File.basename(_1)}:\n#{File.read(_1)}" }.join("\n")
  end

  private

  def start_frr
    FileUtils.mkdir_p([@run, @etc])
    conf = File.join(@etc, 'frr.conf')
    File.write(conf, <<~CONF)
      hostname #{@name}
      log file #{File.join(@dir, 'frr.log')}
      router eigrp #{AS}
       network #{PEER.sub(/\.\d+\z/, '.0')}/24
       network #{PEER_PREFIX}
      exit
    CONF
    File.write(File.join(@etc, 'vtysh.conf'), '')
    sh "chown -R frr:frr #{@run} #{@etc}"
    sh "chmod 777 #{@dir}"
    %w[zebra eigrpd].each do |d|
      log = File.join(@dir, "frr-#{d}.log")
      cmd = "ip netns exec #{@peer_ns} #{FRR}/#{d} -N #{@name} -d -f #{conf} -i #{@run}/#{d}.pid"
      system("#{cmd} > #{log} 2>&1") or raise "failed: #{cmd}\n#{File.read(log)}"
    end
  end

  def cleanup
    %w[eigrpd zebra].each do |d|
      pid = File.read("#{@run}/#{d}.pid").to_i
      Process.kill('TERM', pid) if pid.positive?
    rescue Errno::ENOENT, Errno::ESRCH
      nil
    end
    sleep 0.3
    [@ours_ns, @peer_ns].each { system("ip netns del #{_1} 2>/dev/null") }
    FileUtils.rm_rf([@run, @etc])
  end

  def sh(cmd)
    system(cmd) or raise "failed: #{cmd}"
  end
end
