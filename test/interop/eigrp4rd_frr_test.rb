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
require 'rbconfig'
require_relative 'net'

# eigrp4rd against FRR's eigrpd, the two gates of step 4 (routescope
# docs/design/eigrp.md, "Tests"; docs/interop.md):
#
# - the wire: the adjacency from either side, and each side's route as
#   the other received it, with its vector and the composite each
#   computes;
# - mixed-vendor convergence: a link fails with no feasible successor,
#   eigrp4rd's QUERY crosses to FRR and FRR's REPLY comes back; the
#   failed next hop leaves the kernel, the next hops in both kernels
#   stay loop free through the change, and traffic takes the new path.
#
# Root and FRR, natively or in EIGRP4R_FRR_IMAGE's container.
# EIGRP4R_REQUIRE_FRR makes a run that cannot start fail.
class Eigrp4rdFrr_Test < Test::Unit::TestCase
  def setup
    why = Net.missing
    if why
      flunk "EIGRP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['EIGRP4R_REQUIRE_FRR']
      omit(why)
    end
    @nets = []
  end

  def teardown = @nets&.each(&:close)

  def net(*args)
    Net.new(*args).tap { @nets << _1 }
  end

  # FRR's topology entry for +prefix+: its FD, and each path's via, CD and
  # RD.
  def frr_entry(n, node, prefix)
    text = n.frr(node, "show ip eigrp topology #{prefix}")
    fd = text[/FD is (\d+)/, 1]&.to_i
    paths = text.scan(%r{via (\S+) \((\d+)/(\d+)\)}).map { |via, cd, rd| [via, cd.to_i, rd.to_i] }
    [fd, paths]
  end

  # One link, a delay of 100 tens of microseconds on both ends: FRR's
  # loopback reaches eigrp4rd as 25600 + 2560 + 25600, and ours FRR the
  # same.
  def wire(order)
    n = net("w#{order.first}", { e: :eigrp4rd, f: :frr }, [[:e, :f, { delay: 100 }]])
    e_lo, f_lo = n[:e].loopback, n[:f].loopback
    order.each { n.start(_1); sleep 1 }
    ok = n.wait_for(40) do
      n.neighbors(:e) == [n.address(:f, :e)] && n.neighbors(:f) == [n.address(:e, :f)] &&
        n.next_hops(:e, "#{f_lo}/32").any? && n.next_hops(:f, "#{e_lo}/32").any?
    end
    assert ok, "no adjacency and routes both ways in 40 s, #{order.first} first\n#{n.log(:e)}\n#{n.log(:f)}"

    # FRR's loopback, as eigrp4rd received it.
    d = n.cli(:e, 'show.topology', "prefix=#{f_lo}/32").first
    path = d['paths'].first
    assert_equal({ 'delay' => 2560, 'bandwidth' => 25_600, 'hop_count' => 0, 'reliability' => 255, 'load' => 1 },
                 path['reported'].except('mtu'))
    assert_equal [28_160, 53_760, 53_760], [path['rd'], path['cd'], d['fd']]
    assert_equal [[n.address(:f, :e), 'to-f']], n.next_hops(:e, "#{f_lo}/32")

    # Ours, as FRR received it and computes it.
    assert_equal [53_760, [[n.address(:e, :f), 53_760, 28_160]]], frr_entry(n, :f, "#{e_lo}/32")
    assert_equal [[n.address(:e, :f), 'to-e']], n.next_hops(:f, "#{e_lo}/32")
  end

  def test_the_wire_frr_first = wire(%i[f e])
  def test_the_wire_eigrp4rd_first = wire(%i[e f])

  # s reaches d's loopback straight, and through b at the same cost as
  # its own: b's distance is not below s's, so b is no feasible
  # successor. Cut s–d: s goes Active and queries b; b, whose successor
  # is d, replies; s takes the path through b.
  #
  #       s --- d       every link a delay of 10
  #        \   /
  #          b          s and d eigrp4rd, b FRR
  def test_mixed_vendor_convergence
    n = net('mv', { s: :eigrp4rd, b: :frr, d: :eigrp4rd }, [[:s, :d, {}], [:s, :b, {}], [:b, :d, {}]])
    dest = "#{n[:d].loopback}/32"
    via_d = [[n.address(:d, :s), 'to-d']]
    via_b = [[n.address(:b, :s), 'to-b']]
    %i[d b s].each { n.start(_1) }
    ok = n.wait_for(40) do
      n.neighbors(:s) == [n.address(:d, :s), n.address(:b, :s)].sort && n.neighbors(:b).include?(n.address(:s, :b)) &&
        n.next_hops(:s, dest) == via_d && n.next_hops(:b, dest) == [[n.address(:d, :b), 'to-d']]
    end
    assert ok, "s through d and b through d in 40 s\n#{n.next_hops(:s, dest)} #{n.next_hops(:b, dest)}\n#{n.log(:b)}"
    # FRR sends its End-of-Table by unicast and this route by multicast
    # under one sequence number; eigrp4rd takes both (docs/interop.md).
    heard = n.wait_for(15) { n.cli(:s, 'show.topology', "prefix=#{dest}")&.first&.dig('paths')&.size == 2 }
    assert heard, "s never heard b's route to #{dest}\n#{n.log(:s)}"
    d = n.cli(:s, 'show.topology', "prefix=#{dest}").first
    assert_equal [30_720, [[n.address(:d, :s), 30_720, true], [n.address(:b, :s), 33_280, false]]],
                 [d['fd'], d['paths'].map { _1.values_at('via', 'cd', 'feasible') }.sort_by { _1[1] }], 'no FS'

    capture = IO.popen(['ip', 'netns', 'exec', n[:s].ns, RbConfig.ruby, File.join(Net::EXE, 'eigrp4r'), 'capture',
                        '-i', 'to-b'], err: File::NULL)
    lines = []
    reader = Thread.new { capture.each_line { lines << _1 } }
    sleep 1.5
    n.cut(:s, :d)

    # Both kernels, read b, s, b: a loop is s through b while b, read
    # before and after, goes through s.
    samples = []
    deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + 15
    until Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
      b1, s_hops, b2 = n.next_hops(:b, dest), n.next_hops(:s, dest), n.next_hops(:b, dest)
      samples << [s_hops, b1, b2]
      break if s_hops == via_b && samples.count { _1.first == via_b } > 20
    end
    loops = samples.select { |s_hops, b1, b2| s_hops == via_b && [b1, b2].all? { _1 == [[n.address(:s, :b), 'to-s']] } }
    assert_empty loops, 'a loop between s and b'
    assert_equal via_b, n.next_hops(:s, dest), "s through b\n#{n.log(:s)}"
    assert_not_include samples.drop_while { _1.first == via_d }.map(&:first), via_d, 'the failed next hop left'
    d = n.cli(:s, 'show.topology', "prefix=#{dest}").first
    assert_equal ['passive', 33_280, [n.address(:b, :s)]], d.values_at('state', 'fd', 'successors')

    # The QUERY crossed to FRR and its REPLY came back. The capture is
    # stopped once it has printed the REPLY: what tcpdump still holds is
    # lost when it stops.
    n.wait_for(5) { lines.any? { _1.include?('opcode: Reply') } }
    Process.kill('TERM', capture.pid)
    reader.join(5)
    capture.close
    packets = lines.filter_map { JSON.parse(_1)['packet'] rescue nil }
    routes = lambda do |opcode, from|
      packets.select { _1['summary'].include?("opcode: #{opcode}") && _1['fields'][1]['show'].start_with?("#{from} >") }
             .flat_map { |pk| pk['fields'][2]['children'].select { _1['name'].include?('Route') } }
             .map { |t| t['children'].to_h { [_1['name'], _1['value'] || _1['show']] } }
             .select { _1['destination'] == dest }
    end
    query = routes.('Query', n.address(:s, :b))
    reply = routes.('Reply', n.address(:b, :s))
    seen = packets.reject { _1['summary'].include?('Hello') }.map { "#{_1['fields'][1]['show']} #{_1['summary'][0, 60]}" }
    assert_equal [0xffff_ffff], query.map { _1['delay'] }.uniq, "our QUERY, the destination unreachable\n#{seen.join("\n")}\n#{n.log(:s)}"
    assert_equal [5120], reply.map { _1['delay'] }.uniq, "FRR's REPLY, its distance through d"

    # Traffic takes the new path, both ways: d's own route to s moved too.
    out = n.run(:s, "ping -c 3 -i 0.2 -W 1 -I #{n[:s].loopback} #{n[:d].loopback}")
    assert_match(/ 0% packet loss/, out)
  end
end
