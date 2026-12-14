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

require 'eigrp/daemon/core'

# Two eigrp4rd Cores on one link on one manual clock, each with a
# passive loopback: 10.0.12.ID/24 on e0, 192.0.2.ID/32 on lo. Their
# packets are carried by hand, as the link would; a stopped one hears
# nothing more, as eigrp4rd's loop ends.
class CorePair
  include EIGRP

  attr_reader :a, :b, :clock, :sent

  def self.config(id, **more)
    EIGRP::Daemon::Config.new('as' => 100, 'hello_interval' => 1, 'hold_time' => 3,
                              'interfaces' => { 'e0' => { 'address' => "10.0.12.#{id}/24" },
                                                'lo' => { 'address' => "192.0.2.#{id}/32", 'passive' => true } },
                              **more)
  end

  # netlinks: { a: or b: => a netlink (FakeNetlink) } for a kernel.
  def initialize(netlinks: {}, **config)
    @clock = Runtime::ManualClock.new
    @a = Daemon::Core.new(config: CorePair.config(1, **config), clock: @clock, netlink: netlinks[:a])
    @b = Daemon::Core.new(config: CorePair.config(2, **config), clock: @clock, netlink: netlinks[:b])
    @address = { @a => '10.0.12.1', @b => '10.0.12.2' }
    @sent = Hash.new { |h, k| h[k] = [] }
    @stopped = []
  end

  # Both start, and 5 s go by: the adjacency is up and the loopbacks
  # learned.
  def start = carry(5, @a.start, @b.start)

  def stop(core)
    @stopped << core
    sends = core.stop
    core == @a ? carry(1, sends) : carry(1, [], sends)
  end

  # Each core's sends reach the other; then time moves from timer to
  # timer, for +seconds+.
  def carry(seconds, a_sends = [], b_sends = [])
    queue = a_sends.map { [@a, _1] } + b_sends.map { [@b, _1] }
    stop = @clock.now + seconds
    loop do
      until queue.empty?
        from, send = queue.shift
        @sent[from] << send
        to = from == @a ? @b : @a
        next if @stopped.include?(to)
        next unless send.multicast? || send.to == @address[to]

        to.receive(send.interface, @address[from], send.packet.encode, multicast: send.multicast?)
          .each { queue << [to, _1] }
      end
      due = [@a.next_due, @b.next_due].compact.min
      break if due.nil? || due > stop

      @clock.set(due)
      ([@a, @b] - @stopped).each { |c| c.tick.each { queue << [c, _1] } }
    end
    @clock.set(stop)
  end
end
