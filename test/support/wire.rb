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

# Routers on segments, for tests: each Transport's Send goes to the others
# on its segment, as octets, after +delay+ seconds of protocol time on the
# one scheduler. Every event a router emits is kept in #events.
class Wire
  # One packet put on one receiver's way.
  Hop = Struct.new(:from, :to, :packet, :multicast, :lost, :segment)

  attr_reader :scheduler, :hops

  def initialize(delay: 0.01)
    @scheduler = EIGRP::Runtime::Scheduler.new(EIGRP::Runtime::ManualClock.new)
    @delay = delay
    @routers = {}
    @ports = {} # [router, interface] => [segment, address]
    @events = Hash.new { |h, k| h[k] = [] }
    @hops = []
    @losses = []
  end

  # A router named +name+ with { interface => [segment, address] }.
  def router(name, ports, as: 100, **options)
    ports.each { |ifname, place| @ports[[name, ifname]] = place }
    @routers[name] = EIGRP::Transport.new(scheduler: @scheduler, as: as,
                                          interfaces: ports.transform_values { |(_, address)| address },
                                          output: ->(event) { handle(name, event) }, **options)
  end

  # A router with DUAL: an EIGRP::Router with { interface => [segment,
  # address, { bandwidth:, delay: }] }.
  def eigrp(name, ports, as: 100, **options)
    ports.each { |ifname, (segment, address, _)| @ports[[name, ifname]] = [segment, address] }
    interfaces = ports.transform_values { |(_, address, cost)| { address: address, **(cost || {}) } }
    @routers[name] = EIGRP::Router.new(scheduler: @scheduler, as: as, interfaces: interfaces,
                                       output: ->(event) { handle(name, event) }, **options)
  end

  # A neighbor that misbehaves: an EIGRP::Behaviour running +script+,
  # with the ports and options of #eigrp.
  def behaviour(name, script, ports, as: 100, **options)
    ports.each { |ifname, (segment, address, _)| @ports[[name, ifname]] = [segment, address] }
    interfaces = ports.transform_values { |(_, address, cost)| { address: address, **(cost || {}) } }
    @routers[name] = EIGRP::Behaviour.new(script, scheduler: @scheduler, as: as, interfaces: interfaces,
                                                  output: ->(event) { handle(name, event) }, **options)
  end

  # Every packet on +segment+ lost from now on, as on a cut link whose
  # carrier stays up.
  def cut(segment)
    lose(Float::INFINITY) { |hop| hop.segment == segment }
  end

  def [](name)
    @routers.fetch(name)
  end

  def events(name, type = nil)
    type ? @events[name].grep(type) : @events[name]
  end

  # The next +count+ packets for which the block is true are lost.
  def lose(count = 1, &match)
    @losses << [count, match]
  end

  def run(seconds)
    @scheduler.advance(seconds)
  end

  def now
    @scheduler.now
  end

  # The neighbor +name+ has at +address+.
  def neighbor(name, address)
    @routers.fetch(name).neighbors.find { |nb| nb.address == address }
  end

  private

  def handle(name, event)
    @events[name] << event
    return unless event.is_a?(EIGRP::Transport::Send)

    segment, from = @ports.fetch([name, event.interface])
    @ports.each do |(router, ifname), (seg, address)|
      next if router == name || seg != segment
      next unless event.multicast? || event.to == address

      hop = Hop.new(name, router, event.packet, event.multicast?, false, segment)
      @hops << hop
      next if (hop.lost = lost?(hop))

      octets = event.packet.encode
      @scheduler.after(@delay) do
        @routers[router].receive(octets, interface: ifname, source: from, multicast: hop.multicast)
      end
    end
  end

  def lost?(hop)
    i = @losses.index { |(_, match)| match.call(hop) }
    return false unless i

    @losses[i][0] -= 1
    @losses.delete_at(i) if @losses[i][0].zero?
    true
  end
end
