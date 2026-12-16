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
require 'time'
require_relative 'sim_pair'
require_relative 'fault_matrix'
$LOAD_PATH.unshift(Pair::ROOT) unless $LOAD_PATH.include?(Pair::ROOT)
require 'eigrp4r'

# The fault matrix of routescope docs/design/eigrp.md, "Tests": every
# entry of EIGRP::Fault and every EIGRP::Behaviour, from eigrp4r-sim to
# eigrp4rd, in network namespaces. eigrp4rd is held to what RFC 7868
# expects, but where KNOWN says why not. With EIGRP4R_MATRIX_DOC set, a
# whole run saves eigrp4rd's column (FaultMatrix.save). FRR's column is
# fault_matrix_frr_test.rb. Root, as the interop tier;
# EIGRP4R_REQUIRE_FRR makes a run that cannot fail.
class FaultMatrix_Test < Test::Unit::TestCase
  include EIGRP

  ADDR = Pair::ADDR
  ROUTE = '198.18.0.0/24'
  SIA_TIME = 4

  KNOWN = FaultMatrix::KNOWN
  # Entries not sent, and why.
  NOT_RUN = { source_not_link_local: 'not run: an IPv6 source, and eigrp4r-sim sends IPv4 only' }.freeze

  class << self
    attr_accessor :rows, :behaviours

    # With EIGRP4R_MATRIX_DOC set, a whole run saves eigrp4rd's column in
    # docs/fault-matrix.json and renders docs/fault-matrix.md again.
    def shutdown
      return unless ENV['EIGRP4R_MATRIX_DOC'] && rows && behaviours

      FaultMatrix.save(:eigrp4rd, 'date' => Time.now.utc.strftime('%F'), 'kernel' => `uname -r`.strip,
                                  'versions' => "eigrp4r #{EIGRP::VERSION}, Ruby #{RUBY_VERSION}",
                                  'faults' => rows.to_h { [_1[:name].to_s, _1[:eigrp4rd]] },
                                  'behaviours' => behaviours.to_h { [_1[:name].to_s, _1[:eigrp4rd]] })
    end
  end

  def setup
    if (why = Pair.missing)
      flunk "EIGRP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['EIGRP4R_REQUIRE_FRR']
      omit(why)
    end
    @p = SimPair.new('fm')
    @p.start(:a, sia_time: SIA_TIME)
    @p.start_sim
  end

  def teardown = @p&.close

  # ---- what the sim and eigrp4rd say ----

  def neighbor = @p.cli(:a, 'show.neighbors')&.find { _1['address'] == ADDR[:b] }

  def routes = (@p.cli(:a, 'show.routes') || []).map { _1['prefix'] }

  def mark = @p.log(:a).bytesize

  def log_since(m) = @p.log(:a).byteslice(m..) || ''

  def findings(text) = text.scan(/finding: (\w+):/).flatten.uniq

  def down_reason(text) = text[/#{Regexp.escape(ADDR[:b])} on e0 down: (\w+)/, 1]

  def received = @p.api('GET', '/api/received').last

  # The packets the sim received from +before+ (a received) on.
  def received_since(before)
    now = received
    now['last'].last([now['packets'] - before['packets'], now['last'].size].min)
  end

  def opcodes_since(before, opcode) = received['opcodes'][opcode].to_i - before['opcodes'][opcode].to_i

  # A new adjacency: the sim's neighbor stopped, with a goodbye, and
  # started again with +body+; waits for eigrp4rd to have it up, unless
  # up is false.
  def fresh(body = {}, up: true)
    @p.post('/api/stop')
    goodbye unless @p.wait_for(2) { neighbor.nil? }
    assert @p.wait_for(5) { neighbor.nil? }, 'the goodbye took the neighbor away'
    @p.post('/api/neighbor', body)
    return unless up

    assert @p.wait_for(10) { neighbor&.fetch('state') == 'up' && sim_up? }, "no adjacency: #{@p.log(:a)[-2000..]}"
  end

  # A goodbye HELLO (6.7.7) from the sim's address with no neighbor
  # behind it: what update_from_pending leaves at eigrp4rd goes.
  def goodbye
    @p.post('/api/send', 'opcode' => 'hello',
                         'tlvs' => [{ 'type' => 'parameter', 'k' => Transport::GOODBYE_K, 'hold_time' => 15 }])
  end

  def sim_up?
    n = @p.api('GET', '/api/status').last['interfaces'].first['neighbor']
    n && n['neighbors'].any? { _1['state'] == 'up' && _1['queue'].zero? }
  end

  def with_findings(outcome, text)
    names = findings(text)
    names.empty? ? "#{outcome}; no finding" : "#{outcome}; finding#{'s' if names.size > 1}: #{names.join(', ')}"
  end

  # ---- the catalog ----

  def test_faults
    rows = Fault.names.map do |n|
      { name: n, description: Fault.description(n), expect: Fault.expect(n), rfc: Fault.rfc(n).sub('RFC 7868 ', '') }
    end
    rows.each do |r|
      name = r[:name]
      r[:eigrp4rd] = NOT_RUN[name] || measure(name)
      warn "#{name}: #{r[:eigrp4rd]}" if ENV['EIGRP4R_MATRIX_TRACE']
      next if NOT_RUN[name]

      agrees = FaultMatrix.agrees?(r[:expect], r[:eigrp4rd])
      assert_not_equal false, agrees, "eigrp4rd, #{name}: #{r[:eigrp4rd]}" unless KNOWN[name]
      assert_include findings_in(r[:eigrp4rd]), name.to_s, "eigrp4rd, #{name}" unless KNOWN[name]
    end
    self.class.rows = rows
  end

  def findings_in(cell) = cell[/finding[s]?: (.*)\z/, 1].to_s.split(', ')

  def hello?(name)
    pk = Fault.build(name, as: 100)
    !pk.is_a?(Packet) || pk.opcode == :hello
  end

  def measure(name)
    pending = Fault.state(name) == :pending
    pending ? fresh({}, up: false).then { @p.post('/api/stop') } : fresh
    assert @p.wait_for(5) { neighbor.nil? }, name.to_s if pending
    m = mark
    body = { 'case' => name.to_s }
    body['to'] = ADDR[:a] if pending
    outcome = hello?(name) ? measure_hello(body) : measure_update(name, body, pending)
    with_findings(outcome, log_since(m))
  end

  # The sim silent, and only the entry, every half second for 6 s.
  def measure_hello(body)
    m = mark
    @p.post('/api/behave', 'name' => 'silent', 'after' => 0)
    @p.repeat('/api/fault', body, count: 12, every: 0.5)
    neighbor&.fetch('state') == 'up' ? 'kept up' : "went down: #{down_reason(log_since(m)) || 'gone'}"
  end

  def measure_update(name, body, pending)
    before = received
    answer = @p.post('/api/fault', body)
    sleep 1.5
    seq = answer['sequences'].last
    earlier = answer['sequences'][0..-2].count(seq)
    acks = received_since(before).count { _1['ack'] == seq } - earlier
    route = Fault.build(name, as: 100).tlvs.find { _1.respond_to?(:prefix) }.prefix
    acked = if acks.zero? then 'not acknowledged'
            elsif earlier.positive? then 'acknowledged again'
            else 'acknowledged'
            end
    text = "#{routes.include?(route) ? 'route taken' : 'route not taken'}; #{acked}"
    pending ? "#{text}; neighbor #{neighbor&.fetch('state') || 'gone'}" : text
  end

  # ---- the behaviours ----

  def test_behaviours
    self.class.behaviours = Behaviour::SCRIPTS.map do |name, (does, expect, section)|
      cell = __send__(:"behave_#{name}")
      warn "#{name}: #{cell}" if ENV['EIGRP4R_MATRIX_TRACE']
      { name: name, description: does, expect: expect, rfc: section, eigrp4rd: cell }
    end
  end

  def behave_silent
    fresh
    m = mark
    @p.post('/api/behave', 'name' => 'silent', 'after' => 0)
    assert @p.wait_for(8) { down_reason(log_since(m)) }, 'down at hold time'
    "went down: #{down_reason(log_since(m))}"
  end

  # The sim's route grows past eigrp4rd's FD, with no feasible successor
  # on one link, so eigrp4rd goes Active (transition 4) and queries the
  # sim. A withdrawal would not do: the sim itself would go Active and
  # query eigrp4rd.
  def worsen = @p.post('/api/routes', 'prefix' => ROUTE, 'delay' => 1000)

  # With no acknowledgment, eigrp4rd's QUERY goes again until the retry
  # limit.
  def behave_no_ack
    fresh({ 'routes' => [{ 'prefix' => ROUTE }] })
    @p.post('/api/behave', 'name' => 'no_ack', 'after' => 0)
    sleep 0.5
    before = received
    m = mark
    worsen
    assert @p.wait_for(100) { down_reason(log_since(m)) }, 'reset at the retry limit'
    sent = opcodes_since(before, 'query')
    reason = down_reason(log_since(m))
    assert_equal ['retry_limit', 16], [reason, sent]
    "#{sent} QUERY transmissions, then went down: #{reason}"
  end

  def behave_no_reply = sia('no_reply')

  def behave_sia_reply = sia('sia_reply')

  # eigrp4rd, Active, queries the sim, which holds back its REPLY:
  # SIA-QUERYs every half active time, then stuck in active.
  def sia(script)
    fresh({ 'routes' => [{ 'prefix' => ROUTE }] })
    @p.post('/api/behave', 'name' => script, 'after' => 0)
    before = received
    m = mark
    worsen
    assert @p.wait_for(SIA_TIME * 4) { log_since(m).include?('stuck in active') }, "#{script}: stuck"
    sia = opcodes_since(before, 'sia_query')
    reason = down_reason(log_since(m))
    assert_equal ['stuck_in_active', script == 'no_reply' ? 1 : 3], [reason, sia]
    "#{sia} SIA-QUERY#{'s' if sia > 1}, then stuck in active, went down: #{reason}"
  end

  def behave_k_mismatch
    m = mark
    fresh({ 'behaviour' => 'k_mismatch' }, up: false)
    sleep 4
    assert_nil neighbor
    with_findings('no adjacency', log_since(m))
  end

  # Routes before the INIT exchange ends, and acknowledgments held back
  # for 3 s: eigrp4rd keeps it pending, sends it only its INIT, and takes
  # the route once it is up.
  def behave_skip_init
    @p.post('/api/stop')
    assert @p.wait_for(5) { neighbor.nil? }
    before = received
    m = mark
    start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    @p.post('/api/neighbor', 'behaviour' => 'skip_init', 'hold' => 3, 'routes' => [{ 'prefix' => ROUTE }])
    assert @p.wait_for(2) { neighbor&.fetch('state') == 'pending' }, 'pending first'
    sleep [2.5 - (Process.clock_gettime(Process::CLOCK_MONOTONIC) - start), 0].max
    sent = received_since(before)
    assert_equal 'pending', neighbor&.fetch('state'), 'still pending at 2.5 s'
    others = sent.select { _1['sequence'].to_i.positive? && !Array(_1['flags']).include?('init') }
    assert_empty others, 'nothing but its INIT while pending'
    assert @p.wait_for(20) { neighbor&.fetch('state') == 'up' }, 'then up'
    assert @p.wait_for(5) { routes.include?(ROUTE) }, 'the route once up'
    assert_include findings(log_since(m)), 'update_from_pending'
    with_findings('pending, nothing but its INIT sent to it, then up; route taken once up', log_since(m))
  end

  # One link, so no feasible successor: each withdrawal takes eigrp4rd's
  # route Active, and the route comes back with the next turn.
  def behave_flap
    fresh({ 'routes' => [{ 'prefix' => ROUTE }] })
    m = mark
    @p.post('/api/behave', 'name' => 'flap', 'after' => 0, 'period' => 2)
    assert @p.wait_for(5) { !routes.include?(ROUTE) }, 'withdrawn'
    assert @p.wait_for(5) { routes.include?(ROUTE) }, 'given back'
    active = log_since(m).include?("#{ROUTE} passive to active")
    "withdrawn and given back; #{active ? 'Active on the withdrawal, with no feasible successor on one link' : 'never Active'}"
  end

  def behave_reorder
    fresh({ 'routes' => [{ 'prefix' => ROUTE }] })
    m = mark
    @p.post('/api/behave', 'name' => 'reorder', 'after' => 0)
    extra = %w[198.18.1.0/24 198.18.2.0/24 198.18.3.0/24]
    extra.each do |prefix|
      sleep 0.5
      @p.post('/api/routes', 'prefix' => prefix)
    end
    assert @p.wait_for(5) { (extra + [ROUTE]).all? { routes.include?(_1) } }, "every route: #{routes}"
    dropped = log_since(m).scan(/finding: out_of_order:/).size
    assert_operator dropped, :>=, 1
    'late copies dropped as out of order; every route stands'
  end
end
