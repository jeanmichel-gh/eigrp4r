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

require 'eigrp4r'
require 'eigrp/daemon/core'
require 'eigrp/sim/injector'

# eigrp4rd's Core and eigrp4r-sim's Injector on one manual clock, joined
# by an in-memory link that takes 10 ms each way: the functional tier's
# "core and the injector over an in-memory loopback". Core's e0 is
# 10.0.1.1/24, with 192.0.2.0/24 on a passive loopback; the injector's
# eth1 is 10.0.1.2/24.
#
#   bench = SimBench.new
#   bench.act('neighbor', 'routes' => [{ 'prefix' => '198.18.0.0/24' }])
#   bench.run(3)
#   bench.core.neighbors   # => the injector's neighbor, up
class SimBench
  DUT = '10.0.1.1'
  SIM = '10.0.1.2'
  DELAY = 0.01

  attr_reader :core, :sim, :clock

  def initialize(dut: {}, sim: {})
    @clock = EIGRP::Runtime::ManualClock.new
    dut_file = { 'as' => 100, 'interfaces' => { 'e0' => { 'address' => "#{DUT}/24" },
                                                'lo' => { 'address' => '192.0.2.1/24', 'passive' => true } } }
    @core = EIGRP::Daemon::Core.new(config: EIGRP::Daemon::Config.new(dut_file.merge(dut)), clock: @clock)
    sim_file = { 'as' => 100, 'interfaces' => { 'eth1' => { 'address' => "#{SIM}/24" } } }
    @sim = EIGRP::Sim::Injector.new(config: EIGRP::Sim::Config.new(sim_file.merge(sim)), clock: @clock,
                                     out: ->(sends) { carry(:sim, sends) })
    @wire = []
    carry(:dut, @core.start)
  end

  # An action of the injector, as POST /api/ACTION with +body+.
  def act(action, body = {}) = @sim.act(action, body)

  # Everything due in the next +seconds+: deliveries, and each side's
  # timers.
  def run(seconds)
    limit = @clock.now + seconds
    loop do
      due = [@core.next_due, @sim.next_due, @wire.map(&:first).min].compact.min
      break if due.nil? || due > limit

      @clock.set(due) if due > @clock.now
      arrived, @wire = @wire.partition { _1[0] <= @clock.now }
      arrived.each { |_, from, send| deliver(from, send) }
      carry(:dut, @core.tick) if @core.next_due && @core.next_due <= @clock.now
      carry(:sim, @sim.tick) if @sim.next_due && @sim.next_due <= @clock.now
    end
    @clock.set(limit)
    self
  end

  # The events of eigrp4rd's Core from +mark+ on (its seq), as hashes.
  def dut_events(mark = 0) = @core.events.since(mark).map(&:to_h)

  def dut_neighbor = @core.neighbors.find { _1[:address] == SIM }

  private

  def carry(from, sends)
    sends.each { @wire << [@clock.now + DELAY, from, _1] }
  end

  def deliver(from, send)
    octets = send.packet.encode
    if from == :dut
      return unless send.multicast? || send.to == SIM

      carry(:sim, @sim.receive('eth1', DUT, octets, multicast: send.multicast?))
    else
      return unless send.multicast? || send.to == DUT

      carry(:dut, @core.receive('e0', SIM, octets, multicast: send.multicast?))
    end
  end
end
