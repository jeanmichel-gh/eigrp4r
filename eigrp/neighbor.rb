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

module EIGRP
  # One neighbor, as RFC 7868 5.2 and 5.3 keep it "on a per-neighbor
  # basis": its address and interface, its state, its hold timer, the
  # last sequence number taken from it, its retransmission queue with the
  # round trip time, and Conditionally Received mode. It holds no socket,
  # thread or clock: EIGRP::Transport tells it the time.
  class Neighbor
    # One reliable packet on the queue. sent_at is nil until it is first
    # put on the wire to this neighbor, by multicast or unicast; tries
    # counts those transmissions.
    Entry = Struct.new(:packet, :sent_at, :tries, :multicast) do
      def sequence
        packet.sequence
      end
    end

    # :pending until it acknowledges our INIT UPDATE, then :up (5.3.5).
    attr_reader :state

    attr_reader :address, :interface, :since, :hold_time, :queue

    # When the hold timer runs out (5.3.1).
    attr_reader :expires_at

    # The last sequence number taken from this neighbor, nil before the
    # first (5.2).
    attr_accessor :last_sequence
    # The packet taken under it, to tell a retransmission from a number
    # used again (Validation).
    attr_accessor :last_packet

    # Whether the last packet taken from it had the INIT-Flag.
    attr_accessor :last_init

    # The smoothed round trip time, nil before the first sample, and the
    # retransmission timeout of one try, in seconds.
    attr_reader :srtt, :rto

    # The sequence number of our INIT UPDATE to it.
    attr_accessor :init_sequence

    # The sequence number we owe it an acknowledgment for, nil when none.
    attr_accessor :ack_owed

    # Conditionally Received mode (5.2, 6.5): entered on a HELLO with a
    # SEQUENCE TLV that does not list us; the next multicast sequence the
    # sender named, nil when it named none.
    attr_reader :cr_mode, :cr_sequence

    def initialize(address:, interface:, hold_time:, now:, rto:)
      @address = address
      @interface = interface
      @state = :pending
      @since = now
      @queue = []
      @last_sequence = nil
      @last_init = false
      @srtt = nil
      @rto = rto
      @cr_mode = false
      @cr_sequence = nil
      @init_sequence = nil
      @ack_owed = nil
      heard(hold_time, now)
    end

    def pending?
      @state == :pending
    end

    def up?
      @state == :up
    end

    def up!(now)
      @state = :up
      @since = now
    end

    # 5.3.1: "if any packet is received within the Hold Time period, then
    # the Hold Time period will be reset." A HELLO gives a new hold time.
    def heard(hold_time, now)
      @hold_time = hold_time if hold_time
      @expires_at = now + @hold_time
    end

    def expired?(now)
      now >= @expires_at
    end

    def enter_cr(sequence)
      @cr_mode = true
      @cr_sequence = sequence
    end

    def leave_cr
      @cr_mode = false
      @cr_sequence = nil
    end

    # The packets still owed an acknowledgment, in order. A neighbor with
    # one is behind: a new multicast must not reach it before them (5.2).
    def lagging?
      !@queue.empty?
    end

    def head
      @queue.first
    end

    # When the head must go again, nil when it has not gone yet.
    def retransmit_at
      e = head
      e&.sent_at && e.sent_at + @rto
    end

    # A round trip measured on a packet sent once, so its acknowledgment
    # cannot belong to an earlier copy. RFC 7868 gives no formula: the
    # SRTT is smoothed as TCP's (RFC 6298, alpha 1/8), and the RTO is
    # factor times it, within the bounds.
    def sample(rtt, factor:, min:, max:)
      @srtt = @srtt.nil? ? rtt : (0.875 * @srtt) + (0.125 * rtt)
      @rto = (factor * @srtt).clamp(min, max)
    end

    # What show.neighbors will answer.
    def to_h(now)
      { address: @address, interface: @interface, state: @state, hold: [(@expires_at - now), 0].max.round(3),
        uptime: (now - @since).round(3), srtt: @srtt&.round(6), rto: @rto.round(6), queue: @queue.size,
        last_sequence: @last_sequence }
    end
  end
end
