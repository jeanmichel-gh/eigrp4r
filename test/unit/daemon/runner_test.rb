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
require 'eigrp/daemon/runner'
require_relative '../../support/core_pair'

# eigrp4rd's loop: packets pushed by the sockets' threads reach the
# Core on its own thread, timers run when due, and a job that raises is
# logged, not fatal.
class Runner_Test < Test::Unit::TestCase
  class Io
    attr_reader :acted

    def initialize = @acted = Thread::Queue.new
    def act(sends) = sends.each { @acted << _1 }
  end

  def setup
    @pair = CorePair.new
    @logged = []
    @io = Io.new
    @runner = EIGRP::Daemon::Runner.new(core: @pair.a, io: @io, logger: ->(l, m) { @logged << [l, m] })
  end

  def teardown = @runner.stop

  def test_on_loop_answers_or_raises
    @runner.start
    assert_equal 100, @runner.on_loop { _1.config.as }
    assert_raise_message('no') { @runner.on_loop { raise ArgumentError, 'no' } }
    assert @runner.running?
  end

  # B's HELLO, pushed as a socket's thread pushes it, makes a neighbor
  # of B on A's loop; A answers it with its INIT update.
  def test_a_packet_pushed_reaches_the_core
    hello = @pair.b.start.find { _1.packet.opcode == :hello }
    @runner.start
    @runner.push([:packet, 'e0', '10.0.12.2', true, hello.packet.encode])
    assert_equal ['10.0.12.2'], @runner.on_loop { |c| c.neighbors.map { _1[:address] } }
    sent = 2.times.map { @io.acted.pop(timeout: 1) }.compact
    assert(sent.any? { _1.packet.opcode == :update && _1.to == '10.0.12.2' }, 'its INIT update went out')
  end

  # A's first HELLO is due at once: the loop runs its timer with no
  # packet to wake it.
  def test_timers_run_when_due
    @runner.on_loop { |c| c.start }
    @runner.start
    @pair.clock.advance(1)
    assert_equal :hello, @io.acted.pop(timeout: 2)&.packet&.opcode
  end

  def test_a_packet_that_raises_is_logged
    @runner.start
    @runner.push([:packet, 'e0', '10.0.12.2', true, nil])
    @runner.on_loop { nil }
    assert_equal 1, @logged.size
    assert_match(/\Apacket from 10.0.12.2 on e0: /, @logged.first[1])
    assert @runner.running?
  end

  def test_stop_says_goodbye
    @runner.on_loop { |c| c.start }
    @runner.start
    @runner.stop
    sent = []
    while (s = @io.acted.pop(timeout: 0))
      sent << s
    end
    assert_equal EIGRP::Transport::GOODBYE_K, sent.last.packet.tlvs.first.k
    refute @runner.running?
  end
end
