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
require_relative '../support/sim_bench'

# eigrp4r-sim's Injector against eigrp4rd's Core, on SimBench: each
# action, and what eigrp4rd makes of it.
class Sim_Test < Test::Unit::TestCase
  include EIGRP

  ROUTE = '198.18.0.0/24'

  def setup = @b = SimBench.new

  def up(body = {})
    @b.act('neighbor', body)
    @b.run(3)
    assert_equal 'up', @b.dut_neighbor&.fetch(:state)
  end

  def findings(mark) = @b.dut_events(mark).select { _1[:kind] == 'finding' }

  def fd(prefix = ROUTE) = @b.core.topology(prefix).first&.fetch(:fd)

  # The vector advertised, through eigrp4rd's link (100 Mb/s, 10 tens
  # of us): 256 * (10**7 / 100_000) + 256 * (delay + 10).
  def composite(delay) = 25_600 + (256 * (delay + 10))

  def test_a_neighbor_with_routes_and_the_routes_changed
    answer = @b.act('neighbor', 'routes' => [{ 'prefix' => ROUTE, 'delay' => 100 }])
    assert_equal [], answer[:neighbors], 'none yet'
    @b.run(3)
    assert_equal 'up', @b.dut_neighbor[:state]
    assert_equal [{ via: SimBench::SIM, interface: 'e0' }], @b.core.routes.find { _1[:prefix] == ROUTE }[:next_hops]
    assert_equal composite(100), fd
    nb = @b.sim.status[:interfaces].first[:neighbor]
    assert_equal [{ address: SimBench::DUT, state: 'up', queue: 0 }], nb[:neighbors]
    assert_equal [ROUTE], nb[:routes].map { _1[:prefix] }

    @b.act('routes', 'prefix' => ROUTE, 'delay' => 200)
    @b.run(3)
    assert_equal [composite(200), 'passive'], @b.core.topology(ROUTE).first.values_at(:fd, :state),
                 'the route went Active and came back at the new cost'
    @b.act('routes', 'prefix' => '198.18.1.0/24', 'delay' => 1, 'bandwidth' => 10_000)
    @b.run(3)
    assert_equal 256_000 + (256 * 11), fd('198.18.1.0/24')
    @b.act('routes', 'prefix' => ROUTE, 'withdraw' => true)
    @b.run(3)
    assert_equal ['198.18.1.0/24'], @b.core.routes.map { _1[:prefix] }
  end

  def test_the_neighbor_learns_eigrp4rds_routes
    up
    router = @b.sim.instance_variable_get(:@routers)['eth1']
    assert_equal [[SimBench::DUT, 'eth1']], router.kernel['192.0.2.0/24']
  end

  def test_send_any_packet_or_its_octets
    up
    mark = @b.core.events.seq
    answer = @b.act('send', 'opcode' => 'hello', 'as' => 101, 'tlvs' => [{ 'type' => 'parameter' }])
    assert_equal({ sent: 1, interface: 'eth1', to: '224.0.0.10', octets: 32 }, answer)
    @b.run(0.1)
    assert_match(/\Aas_mismatch/, findings(mark).last[:message])

    mark = @b.core.events.seq
    @b.act('send', 'to' => SimBench::DUT, 'octets' => '0201')
    @b.run(0.1)
    assert_match(/\Atruncated/, findings(mark).last[:message])

    mark = @b.core.events.seq
    @b.act('send', 'to' => SimBench::DUT, 'opcode' => 'update', 'flags' => ['cr'], 'sequence' => 9,
                   'tlvs' => [{ 'type' => 'ipv4_internal', 'next_hop' => '0.0.0.0', 'prefix' => ROUTE }])
    @b.run(0.1)
    assert_match(/\Anot_in_cr_mode/, findings(mark).last[:message])
    assert_equal 3, @b.sim.sent[:send]
  end

  # Each entry, through the injector, makes the finding it is named for
  # at eigrp4rd, dropped or taken as RFC 7868 expects.
  NOT_SENT = { source_not_link_local: 'IPv6 source', auth_mismatch: 'eigrp4rd checks no authentication until step 7' }.freeze
  TAKEN = %i[record].freeze

  def test_every_fault
    (Fault.names - NOT_SENT.keys).each do |name|
      @b = SimBench.new
      up if Fault.state(name) == :up
      mark = @b.core.events.seq
      body = { 'case' => name.to_s }
      body['to'] = SimBench::DUT if Fault.state(name) == :pending
      answer = @b.act('fault', body)
      assert_equal [name, Fault.expect(name), Fault.rfc(name)], answer.values_at(:case, :expect, :rfc)
      @b.run(1)
      f = findings(mark).find { _1[:message].start_with?("#{name}:") }
      assert f, "#{name}: #{findings(mark).map { _1[:message] }}"
      assert_equal !TAKEN.include?(Fault.expect(name)), f[:data][:dropped], name
      assert_equal 1, @b.sim.sent[:fault][name]
    end
  end

  # An entry's packets go under our own counter, past what the neighbor
  # has already sent, and nothing it sends after reuses them.
  def test_a_faults_sequence_numbers_follow_the_neighbors
    up('routes' => [{ 'prefix' => ROUTE }])
    last = @b.dut_neighbor[:last_sequence]
    answer = @b.act('fault', 'case' => 'out_of_order')
    assert_equal [last + 2, last + 1], answer[:sequences]
    @b.run(1)
    @b.act('routes', 'prefix' => '198.18.1.0/24')
    @b.run(1)
    assert_equal last + 3, @b.dut_neighbor[:last_sequence]
    assert_equal ['198.18.1.0/24', Fault::OTHER_ROUTE, ROUTE].sort, @b.core.routes.map { _1[:prefix] }.sort
  end

  def test_k_value_mismatch_takes_the_adjacency_down_and_it_comes_back
    up
    @b.act('fault', 'case' => 'k_value_mismatch')
    @b.run(0.1)
    assert_nil @b.dut_neighbor
    @b.run(6)
    assert_equal 'up', @b.dut_neighbor&.fetch(:state), 'our next HELLO makes it again'
  end

  def test_a_behaviour_switched_on_and_off
    up
    mark = @b.core.events.seq
    answer = @b.act('behave', 'name' => 'silent', 'after' => 0)
    assert_equal ['silent', Behaviour::SCRIPTS[:silent][1]], answer.values_at(:behaviour, :expect).map(&:to_s)
    @b.run(16)
    down = @b.dut_events(mark).find { _1[:message].include?('down') }
    assert_match(/down: hold_time_expired/, down&.fetch(:message))
    assert_equal({ stopped: 'script', behaviour: :silent }, @b.act('stop', 'script' => true))
    @b.run(6)
    assert_equal 'up', @b.dut_neighbor&.fetch(:state), 'its HELLOs again'
    acted = @b.sim.events.since(0).select { _1.kind == :acted }.map(&:message)
    assert_equal ['silent: stops sending'], acted
  end

  def test_k_mismatch_switched_on_and_off
    up
    @b.act('behave', 'name' => 'k_mismatch')
    @b.run(6)
    assert_nil @b.dut_neighbor
    @b.act('stop', 'script' => true)
    @b.run(6)
    assert_equal 'up', @b.dut_neighbor&.fetch(:state)
  end

  def test_flap_stopped_gives_the_route_back
    up('routes' => [{ 'prefix' => ROUTE }])
    @b.act('behave', 'name' => 'flap', 'after' => 0, 'period' => 10)
    @b.run(2)
    assert_empty @b.core.routes
    @b.act('stop', 'script' => true)
    @b.run(2)
    assert_equal [ROUTE], @b.core.routes.map { _1[:prefix] }
    @b.run(20)
    assert_equal [ROUTE], @b.core.routes.map { _1[:prefix] }, 'and flaps no more'
  end

  def test_a_neighbor_started_with_a_behaviour
    mark = @b.core.events.seq
    answer = @b.act('neighbor', 'behaviour' => 'k_mismatch')
    assert_equal ['k_mismatch', 'sends other K-values'], answer.values_at(:behaviour, :description).map(&:to_s)
    @b.run(6)
    assert_nil @b.dut_neighbor
    assert findings(mark).any? { _1[:message].start_with?('k_value_mismatch') }
  end

  def test_stop_says_goodbye
    up
    assert_equal({ stopped: 'neighbor', interface: 'eth1' }, @b.act('stop'))
    @b.run(0.1)
    assert_nil @b.dut_neighbor
    assert @b.dut_events.any? { _1[:message].end_with?('down: goodbye') }
    assert_nil @b.sim.status[:interfaces].first[:neighbor]
    assert_equal({ stopped: nil }, @b.act('stop'))
  end

  def test_what_is_refused_and_why
    refused = ->(klass, action, body, pattern) do
      e = assert_raise(klass, "#{action} #{body}") { @b.act(action, body) }
      assert_match(pattern, e.message)
    end
    refused.(Sim::Refused, 'reboot', {}, /unknown action reboot/)
    refused.(Sim::Refused, 'send', { 'colour' => 'red' }, /not colour/)
    refused.(Sim::Refused, 'send', { 'interface' => 'eth9' }, /interface: one of eth1/)
    refused.(Sim::Refused, 'send', { 'octets' => 'xyz' }, /hex digits/)
    refused.(Sim::Refused, 'send', { 'octets' => '00', 'opcode' => 'hello' }, /not both/)
    refused.(Sim::Refused, 'fault', { 'case' => 'nope' }, /one of truncated/)
    refused.(Sim::Refused, 'fault', { 'case' => 'source_not_link_local' }, /IPv4 only/)
    refused.(Sim::Busy, 'fault', { 'case' => 'duplicate' }, /POST \/api\/neighbor first/)
    refused.(Sim::Busy, 'behave', { 'name' => 'silent' }, /no neighbor on eth1/)
    refused.(Sim::Busy, 'routes', { 'prefix' => ROUTE }, /no neighbor on eth1/)
    refused.(Sim::Refused, 'neighbor', { 'behaviour' => 'dance' }, /one of silent/)
    refused.(Sim::Refused, 'neighbor', { 'routes' => [{ 'prefix' => '198.18.0.0' }] }, /needs its length/)
    refused.(Sim::Refused, 'neighbor', { 'routes' => [{ 'prefix' => ROUTE, 'delay' => 0 }] }, /delay: 0/)
    refused.(Sim::Refused, 'neighbor', { 'after' => -1 }, /after: -1/)
    up
    refused.(Sim::Busy, 'neighbor', {}, /runs on eth1/)
    refused.(Sim::Busy, 'fault', { 'case' => 'update_from_pending', 'to' => SimBench::DUT }, /stop ours on eth1/)
    refused.(Sim::Busy, 'fault', { 'case' => 'duplicate', 'to' => '10.0.1.9' }, /not a neighbor/)
    refused.(Sim::Refused, 'behave', { 'name' => 'skip_init' }, /only from the start/)
    refused.(Sim::Refused, 'routes', { 'prefix' => ROUTE, 'withdraw' => true }, /not advertised/)
    @b.act('routes', 'prefix' => ROUTE)
    refused.(Sim::Busy, 'fault', { 'case' => 'duplicate' }, /wait for acknowledgment/)
    @b.act('behave', 'name' => 'no_reply')
    refused.(Sim::Busy, 'behave', { 'name' => 'silent' }, /no_reply is running/)
  end

  def test_reads
    up
    c = @b.sim.catalog
    assert_equal Fault.names, c[:faults].map { _1[:name] }
    assert_equal [false], c[:faults].reject { _1[:sent] }.map { _1[:sent] }
    assert_equal Behaviour::SCRIPTS.keys, c[:behaviours].map { _1[:name] }
    assert_equal [:skip_init], c[:behaviours].reject { _1[:switched] }.map { _1[:name] }
    r = @b.sim.received
    assert_operator r[:packets], :>=, 2
    assert_equal %i[hello update], r[:opcodes].keys.sort
    assert_equal({ interface: 'eth1', from: SimBench::DUT, multicast: true, opcode: :hello },
                 r[:last].first.slice(:interface, :from, :multicast, :opcode))
    assert_operator @b.sim.sent[:protocol][:hello], :>=, 1
    all = @b.sim.events_since({})
    assert_equal all[:seq], all[:events].last[:seq]
    assert_equal [], @b.sim.events_since('since' => all[:seq].to_s)[:events]
    assert_raise(Sim::Refused) { @b.sim.events_since('since' => 'x') }
  end
end
