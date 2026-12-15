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
require_relative 'net'
require_relative 'sim_pair'
require_relative 'fault_matrix'
$LOAD_PATH.unshift(Net::ROOT) unless $LOAD_PATH.include?(Net::ROOT)
require 'eigrp4r'

# FRR's column of the fault matrix, and FRR against the behaviours:
# routescope docs/design/eigrp.md's step 10, FRR's behaviour (stage 4 of
# protocol-conventions.md's amendment 1). FRR's eigrpd is the receiver;
# eigrp4r-sim sends it each entry of EIGRP::Fault, then runs each
# EIGRP::Behaviour against it, as fault_matrix_test.rb does eigrp4rd.
#
# It records what FRR does and holds FRR to nothing: a cell that differs
# from the RFC is in bold in docs/fault-matrix.md. It fails only when
# the lab cannot be set up or the sim and FRR form no adjacency.
#
# Root, and FRR natively or in its image (EIGRP4R_FRR_IMAGE), as Net
# runs it. With EIGRP4R_MATRIX_DOC set, a whole run saves FRR's column
# (FaultMatrix.save).
#
#   sudo env "PATH=$PATH" EIGRP4R_FRR_IMAGE=quay.io/frrouting/frr:10.7.1 ruby -I. test/interop/fault_matrix_frr_test.rb
class FaultMatrixFrr_Test < Test::Unit::TestCase
  include EIGRP

  ROUTE = '198.18.0.0/24'
  API_PORT = SimPair::API_PORT
  NOT_RUN = { source_not_link_local: 'not run: an IPv6 source, and eigrp4r-sim sends IPv4 only' }.freeze
  # How long a behaviour that waits on FRR's retransmissions or its
  # active time watches. FRR's active time is 3 minutes; its retry limit
  # is not configured here.
  WATCH = Integer(ENV.fetch('EIGRP4R_FRR_WATCH', 90))

  class << self
    attr_accessor :faults, :behaviours, :versions

    # A run of one test keeps the other's cells from the last run.
    def shutdown
      return unless ENV['EIGRP4R_MATRIX_DOC'] && (faults || behaviours)

      last = FaultMatrix.load['frr'] || {}
      FaultMatrix.save(:frr, 'date' => Time.now.utc.strftime('%F'), 'kernel' => `uname -r`.strip,
                             'versions' => versions, 'faults' => faults || last['faults'] || {},
                             'behaviours' => behaviours || last['behaviours'] || {})
    end
  end

  def setup
    if (why = Net.missing)
      flunk "EIGRP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['EIGRP4R_REQUIRE_FRR']
      omit(why)
    end
    @n = Net.new("fm#{name[5, 1]}", { f: :frr, s: :sim }, [[:f, :s, {}]])
    @n.start(:f)
    start_sim
    self.class.versions = "#{@n.frr_version}, eigrp4r #{EIGRP::VERSION}, Ruby #{RUBY_VERSION}"
  end

  def teardown
    if @sim
      Process.kill('KILL', @sim) rescue nil
      Process.wait(@sim) rescue nil
    end
    @n&.close
  end

  # ---- the sim, in s's namespace, on to-f ----

  def frr_address = @n.address(:f, :s)

  def sim_address = @n.address(:s, :f)

  def start_sim
    path = File.join(@n.dir, 'sim.yml')
    File.write(path, JSON.generate({ 'as' => Net::AS, 'hello_interval' => 1, 'hold_time' => 3,
                                     'api' => "127.0.0.1:#{API_PORT}",
                                     'interfaces' => { 'to-f' => { 'address' => "#{sim_address}/24" } } }))
    @sim = spawn('ip', 'netns', 'exec', @n[:s].ns, RbConfig.ruby, File.join(Net::EXE, 'eigrp4r-sim'), '-f', path,
                 '--log', File.join(@n.dir, 'sim.log'), %i[out err] => File.join(@n.dir, 'sim.err'))
    @n.wait_for(10) { api('GET', '/api/status') } or raise 'eigrp4r-sim does not answer'
  end

  def api(method, path, body = nil) = SimPair.calls(@n[:s].ns, [[method, path, body]], every: 0)&.first

  def post(path, body = {})
    status, answer = api('POST', path, body)
    raise "#{path} #{body}: #{status} #{answer}" unless status == 200

    answer
  end

  def repeat(path, body, count:, every:)
    SimPair.calls(@n[:s].ns, [['POST', path, body]] * count, every: every).map do |status, answer|
      raise "#{path} #{body}: #{status} #{answer}" unless status == 200

      answer
    end
  end

  def received = api('GET', '/api/received').last

  def received_since(before)
    now = received
    now['last'].last([now['packets'] - before['packets'], now['last'].size].min)
  end

  def opcodes_since(before, opcode) = received['opcodes'][opcode].to_i - before['opcodes'][opcode].to_i

  def sim_up?
    n = api('GET', '/api/status').last['interfaces'].first['neighbor']
    n && n['neighbors'].any? { _1['state'] == 'up' && _1['queue'].zero? }
  end

  # ---- what FRR says ----

  # The sim as FRR's neighbor: 'up', 'pending', 'down', or nil when FRR
  # does not list it (show ip eigrp neighbors detail).
  def neighbor = neighbor_row&.fetch(:state)

  # Its state, and whether FRR runs a hold timer for it: FRR 10.5.1 prints
  # "-" in Hold on some adjacencies, and then never drops the neighbor.
  def neighbor_row
    text = @n.frr(:f, 'show ip eigrp neighbors detail')
    row = text[/^\d+\s+#{Regexp.escape(sim_address)}\s.*\n\s+Version.*$/] or return nil
    state = { 'Up' => 'up', 'Waiting for Init' => 'pending', 'Down' => 'down' }
            .fetch(row[/,\s*([^,]+)\s*\z/, 1].strip, 'other')
    { state: state, hold: row.split[3] != '-' }
  end

  def routes = @n.frr(:f, 'show ip eigrp topology').scan(/^[PA]\s+(\S+),/).flatten

  def mark = @n.log(:f).bytesize

  def log_since(m) = @n.log(:f).byteslice(m..) || ''

  # The reason FRR logged for the sim's going, if it logged one.
  def down_reason(text)
    line = text.lines.grep(/#{Regexp.escape(sim_address)}/).grep(/down|DOWN|expired|terminat/i).last
    line && line[/(holding time expired|hold.*expired|[A-Z][A-Z -]+(?:received|EXPIRED))/i, 1]&.strip&.downcase&.tr(' ', '_')
  end

  # A new adjacency: the sim's neighbor stopped, with a goodbye, and
  # started again with +body+; waits for FRR to have it up, unless up is
  # false. FRR 10.5.1 can take an INIT that crosses its own as a restart
  # and form on the second, 5 s later (docs/interop.md).
  #
  # With hold, the adjacency must be one whose hold timer FRR runs: tried
  # up to four times, each try that has none counted in @no_hold.
  def fresh(body = {}, up: true, hold: false)
    4.times do
      forget
      post('/api/neighbor', body)
      return unless up

      assert @n.wait_for(30) { neighbor == 'up' && sim_up? },
             "no adjacency: #{@n.frr(:f, 'show ip eigrp neighbors detail')}\n#{@n.log(:f)[-2000..]}"
      return if !hold || neighbor_row&.fetch(:hold)

      @no_hold = @no_hold.to_i + 1
    end
    flunk 'FRR ran no hold timer for the sim in four adjacencies'
  end

  # The sim's neighbor stopped, with a goodbye, until FRR lists it no
  # more. FRR keeps a neighbor it took down for other K-values, listed as
  # Down: cleared then, and FRR started again if that is not enough.
  def forget
    post('/api/stop')
    goodbye unless @n.wait_for(2) { neighbor.nil? }
    return if @n.wait_for(20) { neighbor.nil? }

    @n.frr(:f, 'clear ip eigrp neighbors')
    return if @n.wait_for(10) { neighbor.nil? }

    restart_frr
    assert @n.wait_for(20) { neighbor.nil? }, "FRR still lists the sim: #{neighbor}"
  end

  def goodbye
    post('/api/send', 'opcode' => 'hello',
                      'tlvs' => [{ 'type' => 'parameter', 'k' => Transport::GOODBYE_K, 'hold_time' => 15 }])
  end

  # ---- the catalog ----

  def test_faults
    cells = {}
    only = ENV['EIGRP4R_MATRIX_ONLY']&.split(',')
    Fault.names.each do |n|
      next if only && !only.include?(n.to_s)

      cells[n.to_s] = NOT_RUN[n] || measure(n)
      puts "#{n}: #{cells[n.to_s]}"
    end
    puts "adjacencies with no hold timer, tried again: #{@no_hold.to_i}"
    self.class.faults = cells unless only
  end

  def hello?(name)
    pk = Fault.build(name, as: Net::AS)
    !pk.is_a?(Packet) || pk.opcode == :hello
  end

  # An entry's cell, or what it did to eigrpd: FRR 10.5.1's aborts on
  # some (docs/fault-matrix.md). An eigrpd that aborted is started again
  # for the next entry.
  def measure(name)
    m = mark
    cell = measure_entry(name)
    eigrpd_alive? ? cell : aborted(m)
  rescue Test::Unit::AssertionFailedError, RuntimeError
    raise if eigrpd_alive?

    aborted(m)
  end

  # vtysh says "eigrpd is not running" on its standard error.
  # FRR stopped, both daemons gone, and started again. In FRR's image,
  # Net's `pkill -x` finds neither daemon, and nothing reaps one that
  # exits: each is sent TERM by its pid, and waited for until it is gone
  # or a zombie.
  def restart_frr
    ns = @n[:f].ns
    if Net::IMAGE
      system('docker', 'exec', ns, 'sh', '-c', 'kill -TERM $(pidof zebra eigrpd) 2>/dev/null; true')
      live = "ps -o stat,comm | grep -E ' (zebra|eigrpd)$' | grep -v '^ *Z' || true"
      gone = @n.wait_for(15) { Open3.capture2('docker', 'exec', ns, 'sh', '-c', live).first.strip.empty? }
    else
      @n.stop(:f)
      gone = @n.wait_for(15) { Open3.capture2('ip', 'netns', 'pids', ns).first.strip.empty? }
    end
    raise 'FRR did not stop' unless gone

    @n.start(:f)
  end

  def eigrpd_alive?
    out, = Open3.capture2e(*@n.send(:vtysh, @n[:f]), '-c', 'show ip eigrp neighbors')
    !out.include?('eigrpd is not running')
  end

  # "eigrpd aborted: ASSERTION", from FRR's log, and FRR started again.
  def aborted(m)
    text = log_since(m)
    # FRR logs "../lib/stream.c:281: stream_forward_getp(): assertion (0)
    # failed", then its backtrace; the first frame in eigrpd says where.
    what = text[/(\w+)\(\): assertion \(.*?\) failed/] || text[/Received signal \d+/]
    frame = text[/^EIGRP: (eigrp_\w+)\+0x/, 1]
    what = "#{what}#{", from #{frame}" if frame}" if what
    restart_frr
    "eigrpd aborted#{": #{what}" if what}"
  end

  def measure_entry(name)
    pending = Fault.state(name) == :pending
    if pending
      fresh({}, up: false)
      forget
    else
      fresh({}, hold: hello?(name))
    end
    body = { 'case' => name.to_s }
    body['to'] = frr_address if pending
    hello?(name) ? measure_hello(body) : measure_update(name, body, pending)
  end

  # The sim silent, and only the entry, every half second for 6 s. Once
  # FRR has dropped the sim and sends it its INIT again, the sim has no
  # neighbor on the link and refuses the rest (409): FRR went down.
  def measure_hello(body)
    m = mark
    post('/api/behave', 'name' => 'silent', 'after' => 0)
    answers = SimPair.calls(@n[:s].ns, [['POST', '/api/fault', body]] * 12, every: 0.5) || []
    first = answers.first
    raise "/api/fault #{body}: #{first}" unless first && first[0] == 200

    refused = answers.count { _1[0] == 409 }
    state = neighbor
    return "went down: the sim lost FRR after #{12 - refused} sends#{"; FRR lists it #{state}" if state}" \
      if refused.positive? && state != 'up'
    return 'kept up' if state == 'up'

    "went down: #{down_reason(log_since(m)) || (state ? "listed #{state}" : 'gone')}"
  end

  def measure_update(name, body, pending)
    before = received
    answer = post('/api/fault', body)
    sleep 1.5
    seq = answer['sequences'].last
    earlier = answer['sequences'][0..-2].count(seq)
    acks = received_since(before).count { _1['ack'] == seq } - earlier
    route = Fault.build(name, as: Net::AS).tlvs.find { _1.respond_to?(:prefix) }.prefix
    acked = if acks.zero? then 'not acknowledged'
            elsif earlier.positive? then 'acknowledged again'
            else 'acknowledged'
            end
    text = "#{routes.include?(route) ? 'route taken' : 'route not taken'}; #{acked}"
    pending ? "#{text}; neighbor #{neighbor || 'gone'}" : text
  end

  # ---- the behaviours ----

  def test_behaviours
    rows = {}
    only = ENV['EIGRP4R_MATRIX_ONLY']&.split(',')
    Behaviour::SCRIPTS.each_key do |name|
      next if only && !only.include?(name.to_s)

      rows[name.to_s] = __send__(:"behave_#{name}")
      puts "#{name}: #{rows[name.to_s]}"
    end
    self.class.behaviours = rows unless only
  end

  def behave_silent
    fresh({}, hold: true)
    m = mark
    t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    post('/api/behave', 'name' => 'silent', 'after' => 0)
    gone = @n.wait_for(20) { neighbor != 'up' }
    took = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t).round(1)
    return 'kept up for 20 s' unless gone

    "went down after #{took} s: #{down_reason(log_since(m)) || neighbor || 'gone'}"
  end

  # The sim's route grows past FRR's FD, with no feasible successor on
  # one link: an EIGRP router goes Active and queries the sim.
  def worsen = post('/api/routes', 'prefix' => ROUTE, 'delay' => 1000)

  def topology_line = @n.frr(:f, "show ip eigrp topology #{ROUTE}")[/^[PA] .*?(?=\s*$)/] || 'none'

  # What FRR sent the sim and did while WATCH seconds pass after worsen.
  def watch_after_worsen(seconds)
    before = received
    m = mark
    t = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    worsen
    active = false
    down_at = nil
    while Process.clock_gettime(Process::CLOCK_MONOTONIC) - t < seconds
      active ||= topology_line.start_with?('A ')
      if neighbor != 'up'
        down_at = (Process.clock_gettime(Process::CLOCK_MONOTONIC) - t).round(1)
        break
      end
      sleep 0.5
    end
    sent = %w[query update sia_query reply].to_h { [_1, opcodes_since(before, _1)] }.select { _2.positive? }
    said = sent.empty? ? 'nothing sent' : sent.map { "#{_2} #{_1.upcase.tr('_', '-')}" }.join(', ')
    gone = down_at ? "went down after #{down_at} s: #{down_reason(log_since(m)) || neighbor || 'gone'}" : "kept up #{seconds} s"
    "#{active ? 'Active' : 'never Active'}; #{said}; #{gone}"
  end

  def behave_no_ack
    fresh({ 'routes' => [{ 'prefix' => ROUTE }] })
    assert @n.wait_for(10) { routes.include?(ROUTE) }, 'FRR has the route'
    post('/api/behave', 'name' => 'no_ack', 'after' => 0)
    sleep 0.5
    watch_after_worsen(WATCH)
  end

  def behave_no_reply = sia('no_reply')

  def behave_sia_reply = sia('sia_reply')

  def sia(script)
    fresh({ 'routes' => [{ 'prefix' => ROUTE }] })
    assert @n.wait_for(10) { routes.include?(ROUTE) }, 'FRR has the route'
    post('/api/behave', 'name' => script, 'after' => 0)
    watch_after_worsen(WATCH)
  end

  def behave_k_mismatch
    fresh({ 'behaviour' => 'k_mismatch' }, up: false)
    sleep 6
    state = neighbor
    state.nil? ? 'no adjacency; not listed' : "no adjacency; FRR lists it #{state}"
  end

  def behave_skip_init
    post('/api/stop')
    @n.wait_for(20) { neighbor.nil? }
    post('/api/neighbor', 'behaviour' => 'skip_init', 'hold' => 3, 'routes' => [{ 'prefix' => ROUTE }])
    first = @n.wait_for(3) { neighbor }
    sleep 1.5
    early = routes.include?(ROUTE)
    up = @n.wait_for(20) { neighbor == 'up' }
    later = @n.wait_for(5) { routes.include?(ROUTE) }
    ["#{first || 'not listed'} at first",
     early ? 'route taken before the INIT exchange ended' : 'route not taken while pending',
     up ? 'then up' : 'never up', later ? 'route taken once up' : 'route not taken'].join('; ')
  end

  def behave_flap
    fresh({ 'routes' => [{ 'prefix' => ROUTE }] })
    assert @n.wait_for(10) { routes.include?(ROUTE) }, 'FRR has the route'
    post('/api/behave', 'name' => 'flap', 'after' => 0, 'period' => 2)
    gone = @n.wait_for(6) { !routes.include?(ROUTE) }
    back = gone && @n.wait_for(6) { routes.include?(ROUTE) }
    active = false
    6.times do
      active ||= topology_line.start_with?('A ')
      sleep 0.5
    end
    return 'route kept through the flap' unless gone

    "withdrawn#{back ? ' and given back' : ', not given back'}; #{active ? 'seen Active' : 'never seen Active'}"
  end

  def behave_reorder
    fresh({ 'routes' => [{ 'prefix' => ROUTE }] })
    post('/api/behave', 'name' => 'reorder', 'after' => 0)
    extra = %w[198.18.1.0/24 198.18.2.0/24 198.18.3.0/24]
    extra.each do |prefix|
      sleep 0.5
      post('/api/routes', 'prefix' => prefix)
    end
    all = @n.wait_for(10) { (extra + [ROUTE]).all? { routes.include?(_1) } }
    all ? 'every route stands' : "routes missing: #{(extra + [ROUTE]) - routes}"
  end
end
