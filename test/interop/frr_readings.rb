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
require 'rbconfig'
require 'eigrp4r'
require_relative 'net'

# What FRR's eigrpd does where it parts from RFC 7868, measured on
# namespaces (docs/interop.md, "What FRR does"). It records; it gates
# nothing, and CI does not run it. Root and FRR, natively or in
# EIGRP4R_FRR_IMAGE's container:
#
#   sudo env "PATH=$PATH" ruby test/interop/frr_readings.rb
#   sudo env "PATH=$PATH" EIGRP4R_FRR_IMAGE=quay.io/frrouting/frr:10.7.1 ruby test/interop/frr_readings.rb
#
# Each reading prints what RFC 7868 asks and what FRR did.
module FrrReadings
  module_function

  def say(title, rfc, seen)
    puts "\n#{title}\n  RFC 7868: #{rfc}"
    seen.each { puts "  FRR:      #{_1}" }
  end

  # The EIGRP packets of a capture in +node+'s namespace on +ifname+,
  # while the block runs and +settle+ seconds after.
  def captured(n, node, ifname, settle: 1)
    io = IO.popen(['ip', 'netns', 'exec', n[node].ns, RbConfig.ruby, File.join(Net::EXE, 'eigrp4r'), 'capture',
                   '-i', ifname], err: File::NULL)
    lines = []
    reader = Thread.new { io.each_line { lines << _1 } }
    sleep 1.5
    yield
    sleep settle
    Process.kill('TERM', io.pid)
    reader.join(5)
    io.close
    lines.filter_map { JSON.parse(_1)['packet'] rescue nil }
  end

  # [opcode, source, destination, {route fields}] for each route TLV.
  def routes(packets)
    packets.flat_map do |pk|
      eg = pk['fields'][2]
      opcode = pk['summary'][/opcode: (\w+)/, 1]
      eg['children'].select { _1['name'].include?('Route') }.map do |t|
        [opcode, pk['fields'][1]['show'], t['children'].to_h { [_1['name'], _1['value'] || _1['show']] }]
      end
    end
  end

  def topology_line(n, node, prefix) = n.frr(node, "show ip eigrp topology #{prefix}")[/^[PA] .*?(?=\s*$)/] || 'none'

  def up(n, pairs, seconds = 40)
    n.wait_for(seconds) { pairs.all? { |a, b| n.neighbors(a).include?(n.address(b, a)) } }
  end

  # 1. The successor's neighbor is lost: no feasible successor, so DUAL
  #    goes Active and queries (3.5, event 4).
  def successor_lost
    n = Net.new('r1', { s: :frr, b: :eigrp4rd, d: :eigrp4rd }, [[:s, :d, {}], [:s, :b, {}], [:b, :d, {}]])
    dest = "#{n[:d].loopback}/32"
    %i[d b s].each { n.start(_1) }
    up(n, [%i[s d], %i[s b], %i[b s]])
    n.wait_for(20) { n.next_hops(:s, dest).any? }
    before = [n.next_hops(:s, dest), topology_line(n, :s, dest)]
    packets = captured(n, :b, 'to-s', settle: 15) { n.cut(:s, :d) }
    queries = routes(packets).select { _1[0] == 'Query' && _1[2]['destination'] == dest }
    say("1. #{n.frr_version}: its successor is lost by the Hold Time",
        'no feasible successor, so the route goes Active and a QUERY goes to every neighbor (3.5, event 4)',
        ["before: kernel #{before[0]}, #{before[1]}",
         "15 s after the cut: kernel #{n.next_hops(:s, dest)}, #{topology_line(n, :s, dest)}",
         "neighbors: #{n.neighbors(:s)}", "QUERYs for #{dest} seen by b: #{queries.size}"])
  ensure
    n&.close
  end

  # 2. The successor withdraws the route by UPDATE.
  def withdrawal
    n = Net.new('r2', { q1: :speaker, f: :frr, q2: :speaker }, [[:q1, :f, {}], [:f, :q2, {}]])
    dest = "#{n[:q1].loopback}/32"
    n.start(:f)
    n.start(:q1)
    n.start(:q2)
    up(n, [%i[f q1], %i[f q2]])
    n.wait_for(20) { n.next_hops(:f, dest).any? }
    sleep 2
    n.signal(:q1, 'USR1')
    sleep 10
    queries = %i[q1 q2].sum { |q| n.events(q).count { _1['event'] == 'deliver' && _1['opcode'] == 'query' } }
    say("2. #{n.frr_version}: its successor withdraws the route by UPDATE",
        'the metric is recorded (3.5, "for all steps"); with no feasible successor the route goes Active (event 4)',
        ["10 s after, acknowledged: kernel #{n.next_hops(:f, dest)}, #{topology_line(n, :f, dest)}",
         "QUERYs received by its two neighbors: #{queries}"])
  ensure
    n&.close
  end

  # 3. A QUERY from its successor, with a feasible successor besides.
  def query_from_successor
    n = Net.new('r3', { s: :eigrp4rd, b: :frr, d: :eigrp4rd },
                [[:s, :d, {}], [:s, :b, {}], [:b, :d, { delay: 100 }]])
    dest = "#{n[:d].loopback}/32"
    %i[d b s].each { n.start(_1) }
    up(n, [%i[s d], %i[s b], %i[b s]])
    n.wait_for(20) { n.next_hops(:b, dest) == [[n.address(:s, :b), 'to-s']] && n.next_hops(:s, dest).any? }
    packets = captured(n, :s, 'to-b', settle: 6) { n.cut(:s, :d) }
    reply = routes(packets).find { _1[0] == 'Reply' && _1[2]['destination'] == dest }
    s_hops, b_hops = n.next_hops(:s, dest), n.next_hops(:b, dest)
    loop_now = s_hops == [[n.address(:b, :s), 'to-b']] && b_hops == [[n.address(:s, :b), 'to-s']]
    ping = n.run(:s, "ping -c 3 -i 0.2 -W 1 -I #{n[:s].loopback} #{n[:d].loopback}")[/\d+% packet loss/]
    say("3. #{n.frr_version}: a QUERY from its successor, the destination unreachable",
        'the metric is recorded and its feasible successor through d (RD 28160 < FD 33280) taken: ' \
        'it stays Passive and replies with 53760, its distance through d (3.5, event 2)',
        ["its REPLY: delay #{reply&.dig(2, 'delay')}, bandwidth #{reply&.dig(2, 'bandwidth')}, " \
         "#{reply ? reply[2]['delay'] + reply[2]['bandwidth'] : 'none'} in all",
         "then: s through #{s_hops}, b through #{b_hops}#{loop_now ? ', a loop' : ''}; ping from s to d: #{ping}",
         "b's entry: #{topology_line(n, :b, dest)}"])
  ensure
    n&.close
  end

  # 4. Sequence numbers, from eigrp4rd's findings while FRR talks to it.
  # 5. A route's vector one hop further: the slowest bandwidth and one
  #    more hop (5.6.1.1).
  def vector_and_sequence
    n = Net.new('r5', { e: :eigrp4rd, f: :frr, g: :eigrp4rd }, [[:e, :f, {}], [:f, :g, { bandwidth: 10_000 }]])
    dest = "#{n[:g].loopback}/32"
    %i[g f e].each { n.start(_1) }
    up(n, [%i[e f], %i[f e], %i[f g], %i[g f]])
    n.wait_for(20) { n.next_hops(:e, dest).any? }
    sleep 3
    path = n.cli(:e, 'show.topology', "prefix=#{dest}").first['paths'].first
    say("4. #{n.frr_version}: sequence numbers",
        'each packet "will have a 32-bit sequence number that is unique with respect to a sending router" (6.5)',
        %i[e g].map { |x| "#{x}: #{n.log(x).scan(/sequence_reused: sequence \d+/).size} packets under a number used before" })
    say("5. #{n.frr_version}: g's loopback, behind a 10 Mb/s link, as FRR passes it on",
        'the vector one hop further: the slowest bandwidth, 256000, and one more hop, 1 (5.6.1.1); ' \
        "so FRR's own FD 256000 + 2560 + 2560 = 261120",
        ["sent to e: bandwidth #{path['reported']['bandwidth']}, hop count #{path['reported']['hop_count']}, " \
         "delay #{path['reported']['delay']}",
         "its own entry: #{topology_line(n, :f, dest)}"])
  ensure
    n&.close
  end
end

module FrrReadings
  module_function

  # 6. Wide metrics (6.9): what FRR sends, and whether it takes a route
  #    in a Multiprotocol Internal Route TLV from our speaker.
  def wide_metrics
    ENV['EIGRP4R_SPEAKER_WIDE'] = '1'
    n = Net.new('r6', { q: :speaker, f: :frr }, [[:q, :f, {}]])
    dest = "#{n[:q].loopback}/32"
    n.start(:f)
    n.start(:q)
    up(n, [%i[f q]])
    sleep 5
    sent = n.events(:q).select { _1['event'] == 'deliver' }.flat_map { _1['tlvs'] }.map { _1['type'] }.uniq
    packets = ->(kind) { n.events(:q).select { _1['event'] == kind }.map { EIGRP::Packet.new([_1['hex']].pack('H*')) } }
    ours = packets.('send').find { |pk| pk.tlvs.grep(EIGRP::TLV::MpInternal).any? }
    acked = ours && packets.('receive').any? { _1.ack == ours.sequence }
    say("6. #{n.frr_version}: wide metrics",
        'a Multiprotocol Internal Route TLV carries a route with wide metrics (6.9.3)',
        ["the route TLVs it sent us: #{sent - %w[parameter software_version sequence multicast_sequence]}",
         "our route in a multiprotocol TLV, #{acked ? 'acknowledged' : 'not acknowledged'}: " \
         "kernel #{n.next_hops(:f, dest)}, " \
         "#{topology_line(n, :f, dest)}"])
  ensure
    ENV.delete('EIGRP4R_SPEAKER_WIDE')
    n&.close
  end
end

if $PROGRAM_NAME == __FILE__
  why = Net.missing
  abort "frr_readings: #{why}" if why
  %i[successor_lost withdrawal query_from_successor vector_and_sequence wide_metrics].each { FrrReadings.send(_1) }
end
