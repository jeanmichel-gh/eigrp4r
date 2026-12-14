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
require 'eigrp4r'

# EIGRP::Neighbor alone: one neighbor's state, hold timer, queue, round
# trip time and Conditionally Received mode (RFC 7868 5.2, 5.3).
# Transport drives it in test/unit/transport_test.rb.
class Neighbor_Test < Test::Unit::TestCase
  include EIGRP

  def neighbor(now: 100.0)
    Neighbor.new(address: '10.0.0.2', interface: 'eth0', hold_time: 15, now: now, rto: 5.0)
  end

  def entry(sequence, sent_at = nil)
    Neighbor::Entry.new(Packet.new(opcode: :update, as: 100, sequence: sequence), sent_at, 0, false)
  end

  # 5.3.5: pending until it acknowledges our INIT UPDATE.
  def test_pending_then_up
    nb = neighbor
    assert nb.pending?
    refute nb.up?
    assert_equal 100.0, nb.since
    nb.up!(103.0)
    assert nb.up?
    assert_equal 103.0, nb.since
  end

  # 5.3.1: any packet resets the hold timer; a HELLO gives a new hold
  # time.
  def test_the_hold_timer
    nb = neighbor
    assert_equal 115.0, nb.expires_at
    refute nb.expired?(114.9)
    assert nb.expired?(115.0)
    nb.heard(nil, 110.0)
    assert_equal 125.0, nb.expires_at, 'a packet that is not a HELLO keeps the hold time'
    nb.heard(30, 111.0)
    assert_equal 30, nb.hold_time
    assert_equal 141.0, nb.expires_at
  end

  # The SRTT smoothed with alpha 1/8; the RTO factor times it, within
  # its bounds.
  def test_srtt_and_rto
    nb = neighbor
    assert_nil nb.srtt
    assert_equal 5.0, nb.rto, 'rto_max before any sample'
    nb.sample(0.1, factor: 6.0, min: 0.2, max: 5.0)
    assert_in_delta 0.1, nb.srtt, 1e-9
    assert_in_delta 0.6, nb.rto, 1e-9
    nb.sample(0.9, factor: 6.0, min: 0.2, max: 5.0)
    assert_in_delta (0.875 * 0.1) + (0.125 * 0.9), nb.srtt, 1e-9
    nb.sample(0.001, factor: 6.0, min: 0.2, max: 5.0)
    assert_operator nb.rto, :>=, 0.2
    10.times { nb.sample(3.0, factor: 6.0, min: 0.2, max: 5.0) }
    assert_equal 5.0, nb.rto, 'never above rto_max'
  end

  # 5.2: a neighbor with packets owed an acknowledgment is behind; the
  # head goes again one RTO after it was sent.
  def test_the_queue
    nb = neighbor
    refute nb.lagging?
    assert_nil nb.head
    assert_nil nb.retransmit_at
    nb.queue << entry(7) << entry(8)
    assert nb.lagging?
    assert_equal 7, nb.head.sequence
    assert_nil nb.retransmit_at, 'not sent yet'
    nb.head.sent_at = 101.0
    assert_equal 106.0, nb.retransmit_at
  end

  # 5.2, 6.5: CR-Mode with the sequence the sender named.
  def test_conditionally_received_mode
    nb = neighbor
    refute nb.cr_mode
    nb.enter_cr(42)
    assert nb.cr_mode
    assert_equal 42, nb.cr_sequence
    nb.leave_cr
    refute nb.cr_mode
    assert_nil nb.cr_sequence
  end

  # What show.neighbors will answer.
  def test_to_h
    nb = neighbor
    nb.queue << entry(1)
    nb.last_sequence = 9
    assert_equal({ address: '10.0.0.2', interface: 'eth0', state: :pending, hold: 10.0, uptime: 5.0,
                   srtt: nil, rto: 5.0, queue: 1, last_sequence: 9 }, nb.to_h(105.0))
    assert_equal 0, nb.to_h(200.0)[:hold], 'never below zero'
  end
end
