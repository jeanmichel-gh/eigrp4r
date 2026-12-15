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
require_relative 'lab'

# Network namespaces joined by veth pairs, each running eigrp4rd or FRR's
# zebra and eigrpd, for the gates with FRR (docs/interop.md). Root,
# iproute2, tc and FRR: native by default, or with +image+ (or
# EIGRP4R_FRR_IMAGE) a container of that image, whose network namespace
# is the node's, as quay.io/frrouting/frr:10.7.1.
#
#   net = Net.new('w', { a: :eigrp4rd, f: :frr }, [[:a, :f, { delay: 10 }]])
#   net.start(:f); net.start(:a)
#   net.wait_for { net.frr(:f, 'show ip eigrp neighbors').include?('10.0.1.1') }
#   net.close
#
# Link n is 10.0.n.0/24, its first node .1 and its second .2, on
# interfaces named to-PEER. Node i's loopback is 192.0.2.i/32 on dummy0,
# which it advertises. Every interface sends a HELLO each second, with a
# Hold Time of 3 s, on both kinds of router. With +auth+, { mode:,
# keys: { node => key } }, a node with a key authenticates every link in
# that mode: eigrp4rd's interfaces, and FRR's through a key chain.
class Net
  ROOT = File.expand_path('../..', __dir__)
  EXE = File.join(ROOT, 'exe')
  AS = 100
  IMAGE = ENV['EIGRP4R_FRR_IMAGE'].to_s.empty? ? nil : ENV['EIGRP4R_FRR_IMAGE']

  # Why the tier cannot run, or nil.
  def self.missing(image = IMAGE)
    return Lab.missing || ('needs tc' unless system('which tc > /dev/null')) unless image

    return 'needs root, for network namespaces' unless Process.uid.zero?

    "needs the image #{image}" unless system("docker image inspect #{image} > /dev/null 2>&1")
  end

  Node = Struct.new(:name, :kind, :ns, :loopback, :interfaces)
  Interface = Struct.new(:name, :address, :peer, :bandwidth, :delay)

  attr_reader :dir, :nodes

  # +kinds+: node => :eigrp4rd or :frr. +links+: [x, y, options], with
  # options bandwidth (kb/s) and delay (tens of microseconds), the same
  # on both ends.
  def initialize(name, kinds, links, image: IMAGE, auth: nil)
    @name = name
    @auth = auth
    @image = image
    @dir = Dir.mktmpdir("eigrp4r-#{name}")
    FileUtils.chmod(0o777, @dir)
    @pids = {}
    @nodes = kinds.each_with_index.to_h do |(n, kind), i|
      [n, Node.new(n, kind, "e4-#{name}-#{n}", "192.0.2.#{i + 1}", {})]
    end
    cleanup
    @nodes.each_value do |n|
      @image && n.kind == :frr ? container(n) : sh("ip netns add #{n.ns}")
      sh "ip -n #{n.ns} link set lo up"
      sh "ip -n #{n.ns} link add dummy0 type dummy"
      sh "ip -n #{n.ns} addr add #{n.loopback}/32 dev dummy0"
      sh "ip -n #{n.ns} link set dummy0 up"
      sh "ip netns exec #{n.ns} sysctl -qw net.ipv4.ip_forward=1"
    end
    links.each.with_index(1) do |(x, y, options), i|
      a, b = @nodes.fetch(x), @nodes.fetch(y)
      sh "ip link add to-#{y} netns #{a.ns} type veth peer to-#{x} netns #{b.ns}"
      [[a, b, 1], [b, a, 2]].each do |n, peer, host|
        ifc = Interface.new("to-#{peer.name}", "10.0.#{i}.#{host}", peer.name,
                            options.fetch(:bandwidth, 100_000), options.fetch(:delay, 10))
        n.interfaces[ifc.name] = ifc
        sh "ip -n #{n.ns} addr add #{ifc.address}/24 dev #{ifc.name}"
        sh "ip -n #{n.ns} link set #{ifc.name} up"
      end
    end
  end

  def [](n) = @nodes.fetch(n)

  def start(n)
    node = self[n]
    case node.kind
    when :frr then start_frr(node)
    when :speaker then start_speaker(node)
    else start_eigrp4rd(node)
    end
  end

  # A :speaker node's events (test/interop/speaker.rb), one Hash each.
  def events(n)
    File.readlines(File.join(@dir, "#{n}-events.jsonl")).map { JSON.parse(_1) }
  rescue Errno::ENOENT
    []
  end

  # A signal to a :speaker or eigrp4rd node.
  def signal(n, sig) = Process.kill(sig, @pids.fetch(n))

  # Stops one node's routers: eigrp4rd with TERM, so it says goodbye.
  def stop(n)
    node = self[n]
    if node.kind == :frr
      %w[eigrpd zebra].each { kill_frr(node, _1) }
    else
      pid = @pids.delete(n) or return
      Process.kill('TERM', pid)
      Process.wait(pid)
    end
  end

  def close
    @nodes.each_key { |n| stop(n) rescue nil }
    cleanup
    FileUtils.rm_rf(@dir)
  end

  # The address of +n+ on its link to +peer+.
  def address(n, peer) = self[n].interfaces.fetch("to-#{peer}").address

  # Every packet on the link between +x+ and +y+ lost, both ways, as a
  # cable cut that leaves carrier up: each side finds it by its Hold Time.
  def cut(x, y)
    sh "tc -n #{self[x].ns} qdisc add dev to-#{y} root netem loss 100%"
    sh "tc -n #{self[y].ns} qdisc add dev to-#{x} root netem loss 100%"
  end

  # +n+'s next hops in its kernel for +prefix+: [[gateway, device]],
  # sorted, or [] when it has no route; its own connected route is
  # [[nil, device]].
  def next_hops(n, prefix)
    out, = Open3.capture2('ip', '-n', self[n].ns, '-j', 'route', 'show', 'exact', prefix)
    JSON.parse(out.empty? ? '[]' : out).flat_map do |r|
      (r['nexthops'] || [r]).map { [_1['gateway'], _1['dev']] }
    end.sort_by(&:to_s)
  end

  # eigrp4r-cli's answer on +n+, parsed, or nil.
  def cli(n, *args)
    out, status = Open3.capture2e('ip', 'netns', 'exec', self[n].ns, RbConfig.ruby, File.join(EXE, 'eigrp4r-cli'),
                                  '-s', socket(n), *args)
    status.success? ? JSON.parse(out) : nil
  end

  def frr(n, cmd)
    out, = Open3.capture2(*vtysh(self[n]), '-c', cmd)
    out
  end

  # The FRR that runs: the image, or the native version.
  def frr_version
    @image || `#{Lab::FRR}/eigrpd --version`.lines.first.strip
  end

  # The addresses +n+ has as neighbors, up.
  def neighbors(n)
    if self[n].kind == :frr
      frr(n, 'show ip eigrp neighbors').scan(/^\d+\s+(\d+\.\d+\.\d+\.\d+)\s/).flatten.sort
    else
      (cli(n, 'show.neighbors') || []).select { _1['state'] == 'up' }.map { _1['address'] }.sort
    end
  end

  def run(n, cmd)
    out, = Open3.capture2e("ip netns exec #{self[n].ns} #{cmd}")
    out
  end

  def log(n)
    logs = Dir[File.join(@dir, "#{n}*.log")].map { "#{File.basename(_1)}:\n#{File.read(_1)}" }
    logs << "frr.log:\n#{`docker exec #{self[n].ns} cat /var/log/frr.log 2>&1`}" if @image && self[n].kind == :frr
    logs.join("\n")
  end

  def wait_for(seconds = 30)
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

  def socket(n) = "@eigrp4rd-#{@name}-#{n}"

  # test/interop/speaker.rb on the node's one link, advertising the
  # node's loopback.
  def start_speaker(node)
    i = node.interfaces.values.first
    @pids[node.name] = spawn('ip', 'netns', 'exec', node.ns, RbConfig.ruby, File.join(ROOT, 'test/interop/speaker.rb'),
                             i.name, i.address, AS.to_s, "#{node.loopback}/32", File.join(@dir, "#{node.name}-events.jsonl"),
                             %i[out err] => File.join(@dir, "#{node.name}-speaker.log"))
  end

  def start_eigrp4rd(node)
    key = @auth && @auth[:keys][node.name]
    interfaces = node.interfaces.values.to_h do |i|
      settings = { 'address' => "#{i.address}/24", 'bandwidth' => i.bandwidth, 'delay' => i.delay }
      settings['authentication'] = { 'mode' => @auth[:mode], 'key' => key } if key
      [i.name, settings]
    end
    interfaces['dummy0'] = { 'address' => "#{node.loopback}/32", 'passive' => true }
    path = File.join(@dir, "#{node.name}.yml")
    File.write(path, JSON.generate({ 'as' => AS, 'hello_interval' => 1, 'hold_time' => 3,
                                     'socket' => socket(node.name), 'interfaces' => interfaces }))
    @pids[node.name] = spawn('ip', 'netns', 'exec', node.ns, RbConfig.ruby, File.join(EXE, 'eigrp4rd'), '-f', path,
                             '--log', File.join(@dir, "#{node.name}-eigrp4rd.log"),
                             %i[out err] => File.join(@dir, "#{node.name}-eigrp4rd.err.log"))
  end

  def frr_run(node) = "/var/run/frr/#{node.ns}"
  def frr_etc(node) = "/etc/frr/#{node.ns}"

  def vtysh(node) = @image ? ['docker', 'exec', node.ns, 'vtysh'] : ['vtysh', '-N', node.ns]

  # A container of the image with no network of its own, its namespace
  # named as the node's, so ip -n and the veth pairs reach it.
  def container(node)
    sh "docker run -d --rm --name #{node.ns} --network none --privileged --entrypoint sleep #{@image} infinity"
    pid = sh("docker inspect -f '{{.State.Pid}}' #{node.ns}").strip
    sh "ip netns attach #{node.ns} #{pid}"
  end

  def start_frr_in_container(node)
    conf = "hostname #{node.name}\nlog file /var/log/frr.log\n"
    sh "docker exec #{node.ns} sh -c 'mkdir -p /var/run/frr /var/log && printf \"#{conf}\" > /etc/frr/frr.conf && " \
       "touch /etc/frr/vtysh.conf /var/log/frr.log && chown -R frr:frr /var/run/frr /etc/frr /var/log/frr.log'"
    %w[zebra eigrpd].each { sh "docker exec #{node.ns} /usr/lib/frr/#{_1} -d -f /etc/frr/frr.conf" }
  end

  def start_frr(node)
    return start_frr_in_container(node).then { configure_frr(node) } if @image

    FileUtils.mkdir_p([frr_run(node), frr_etc(node)])
    conf = File.join(frr_etc(node), 'frr.conf')
    File.write(conf, "hostname #{node.name}\nlog file #{File.join(@dir, "#{node.name}-frr.log")}\n")
    File.write(File.join(frr_etc(node), 'vtysh.conf'), '')
    sh "chown -R frr:frr #{frr_run(node)} #{frr_etc(node)}"
    %w[zebra eigrpd].each do |d|
      log = File.join(@dir, "#{node.name}-#{d}.log")
      cmd = "ip netns exec #{node.ns} #{Lab::FRR}/#{d} -N #{node.ns} -d -f #{conf} -i #{frr_run(node)}/#{d}.pid"
      system("#{cmd} > #{log} 2>&1") or raise "failed: #{cmd}\n#{File.read(log)}"
    end
    configure_frr(node)
  end

  def configure_frr(node)
    # FRR 10.5.1's eigrpd refuses an interface's eigrp settings read from
    # its file at start ("internal inconsistency" in validation), and
    # keeps a connected network's first metric when they change later.
    # They are refused, too, on an interface in no EIGRP network, and a
    # route learned before they change keeps a path at the old metric.
    # So they are given through vtysh once it runs, with each link
    # passive meanwhile: router eigrp and its networks (10.7.1 refuses a
    # passive interface before its network), the interfaces, then the
    # links active. The bandwidth is eigrpd's own:
    # zebra's goes through mgmtd, which is not run here.
    links = node.interfaces.values
    lines = ["router eigrp #{AS}", "eigrp router-id #{node.loopback}",
             *links.map { "network #{_1.address.sub(/\.\d+\z/, '.0')}/24" },
             "network #{node.loopback}/32", *links.map { "passive-interface #{_1.name}" }, 'exit']
    lines += links.flat_map do |i|
      ["interface #{i.name}", "eigrp bandwidth #{i.bandwidth}", "delay #{i.delay}",
       'ip hello-interval eigrp 1', 'ip hold-time eigrp 3', 'exit']
    end
    if (key = @auth && @auth[:keys][node.name])
      lines += ['key chain eigrp4r', 'key 1', "key-string #{key}", 'exit', 'exit']
      lines += links.flat_map do |i|
        ["interface #{i.name}", "ip authentication mode eigrp #{AS} #{@auth[:mode]}",
         "ip authentication key-chain eigrp #{AS} eigrp4r", 'exit']
      end
    end
    lines += ["router eigrp #{AS}", *links.map { "no passive-interface #{_1.name}" }, 'exit']
    out, = Open3.capture2e(*vtysh(node), '-c', 'configure terminal', *lines.flat_map { ['-c', _1] })
    raise "FRR's settings on #{node.name}: #{out}" unless out.strip.empty?
  end

  def kill_frr(node, d)
    return system("docker exec #{node.ns} pkill -x #{d} > /dev/null 2>&1") if @image

    pid = File.read("#{frr_run(node)}/#{d}.pid").to_i
    Process.kill('TERM', pid) if pid.positive?
  rescue Errno::ENOENT, Errno::ESRCH
    nil
  end

  def cleanup
    @nodes.each_value do |n|
      if n.kind == :frr && @image
        system("docker rm -f #{n.ns} > /dev/null 2>&1")
      elsif n.kind == :frr
        %w[eigrpd zebra].each { kill_frr(n, _1) }
        FileUtils.rm_rf([frr_run(n), frr_etc(n)])
      end
    end
    sleep 0.3 if !@image && @nodes.any? { _2.kind == :frr }
    @nodes.each_value { system("ip netns del #{_1.ns} 2>/dev/null") }
  end
end
