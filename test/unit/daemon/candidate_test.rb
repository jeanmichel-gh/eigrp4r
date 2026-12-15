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
require 'eigrp/daemon/core'
require_relative '../../support/core_pair'
require_relative '../../support/fake_netlink'

# config.* on two Cores: what a commit makes live, what resets every
# neighbor, and what it refuses until a restart (Candidate).
class Candidate_Test < Test::Unit::TestCase
  include EIGRP::Daemon

  B_LOOP = '192.0.2.2/32'

  def setup
    @kernel = FakeNetlink.new
    @pair = CorePair.new(netlinks: { a: @kernel })
    @pair.start
    @a = @pair.a
    @c = @a.candidate
    @mark = @a.events.seq
  end

  # Loads +lines+ and commits; B hears what A sends, for a second.
  def commit(*lines, **p)
    assert_equal({ errors: [] }, @c.load('lines' => lines))
    answer, sends = @c.commit(p.transform_keys(&:to_s))
    @pair.carry(1, sends)
    answer
  end

  def cd = @a.topology(B_LOOP).first[:paths].first[:cd]
  def events(kind) = @a.events.since(@mark).select { _1.kind == kind }
  def downs = events(:neighbor).select { _1.data[:state] == 'down' }

  # A key given or changed is live, from the next packet on: B, with no
  # key, goes at its Hold Time, and comes back once it has the same.
  def test_authentication_is_live
    lines = ['set interfaces e0 authentication mode md5', 'set interfaces e0 authentication key secret']
    a = commit(*lines)
    assert_equal [true, []], a.values_at(:ok, :warnings)
    @pair.carry(4)
    assert_equal ['hold_time_expired'], downs.map { _1.data[:reason] }
    assert_empty @a.neighbors
    assert_equal 'md5', @a.interfaces.first[:authentication]
    b = @pair.b.candidate
    assert_equal({ errors: [] }, b.load('lines' => lines))
    _, sends = b.commit({})
    @pair.carry(6, [], sends)
    assert_equal ['up'], @a.neighbors.map { _1[:state] }
    assert @pair.sent[@a].last(3).all? { _1.packet.tlvs.first.is_a?(EIGRP::TLV::Authentication) }
  end

  def test_a_links_cost_is_live
    assert_equal 30_720, cd
    a = commit('set interfaces e0 delay 20')
    assert_equal [true, [], ['set interfaces e0 delay 20']], a.values_at(:ok, :warnings, :changes)
    assert_equal 33_280, cd, '256 x (100 + 10 + 20), through the slower link'
    assert_empty downs
    assert_equal 20, @a.config.interfaces['e0'][:delay]
    assert_equal 1, events(:config).size
  end

  def test_hello_and_hold_are_live
    commit('set hold_time 9', 'set hello_interval 2')
    assert_equal [2, 9], @a.router.transport.settings.values_at(:hello_interval, :hold_time)
    @pair.carry(3)
    assert_operator @pair.b.neighbors.first[:hold_left], :>, 3, 'B reads the new Hold Time from the next HELLO'
    assert_empty downs
  end

  def test_the_active_time_is_live
    commit('set sia_time 40')
    assert_equal 40, @a.router.dual.sia_time
    assert_empty downs
  end

  def test_the_kernel_metric_is_live
    assert_equal [[B_LOOP, 90]], @kernel.table.keys
    commit('set kernel_metric 70')
    assert_equal [[B_LOOP, 70]], @kernel.table.keys
    assert_equal [[:add, B_LOOP], [:delete, B_LOOP]], @kernel.calls.last(2), 'added at the new one, then deleted'
    assert_empty downs
  end

  def test_max_paths_resets_every_neighbor
    check = commit('set max_paths 2', check: true)
    assert_equal ['every neighbor would be reset, and our routes out of the kernel until they are learned again ' \
                  '(max_paths: DUAL takes it once, when it is built)'], check[:warnings]
    assert_equal 4, @a.router.dual.max_paths, 'a check changes nothing'
    old = @a.router
    a, sends = @c.commit
    assert_match(/\Aevery neighbor was reset/, a[:warnings].first)
    refute_same old, @a.router
    assert_equal 2, @a.router.dual.max_paths
    assert_equal ['config'], downs.map { _1.data[:reason] }
    assert_empty @kernel.ours, 'out until learned again'
    b_mark = @pair.b.events.seq
    @pair.carry(5, sends)
    b_downs = @pair.b.events.since(b_mark).select { _1.kind == :neighbor && _1.data[:state] == 'down' }
    assert_equal ['goodbye'], b_downs.map { _1.data[:reason] }, 'B was told goodbye'
    assert_equal({ B_LOOP => [['10.0.12.2', 'e0']] }, @kernel.ours)
    assert_equal 30_720, cd
  end

  def test_as_and_k_reset_too
    %w[as k].each do |key|
      lines = key == 'as' ? ['set as 200'] : ['delete k'] + %w[1 0 1 0 0 1].map { "set k #{_1}" }
      @c.load('lines' => lines)
      assert_match(/\(#{key}: every HELLO carries/, @c.commit('check' => true).first[:warnings].first, key)
      @c.discard
    end
  end

  def test_what_needs_a_restart_is_refused
    a, sends = commit_refused('set socket @other', 'set interfaces e1 address 10.0.13.1/24', 'delete interfaces lo',
                              'set interfaces e0 address 10.0.12.9/24')
    assert_equal false, a[:ok]
    assert_equal ['socket: the API socket is bound once, at start, and this request came on it',
                  'interface e1 added: the raw sockets are opened once, at start, one for each interface that is not passive',
                  'interface lo removed: the raw sockets are opened once, at start, one for each interface that is not passive',
                  'interfaces e0 address: the neighbors know us by it, and its socket and connected network are set up once, at start'],
                 a[:errors]
    assert_empty sends
    assert_equal '10.0.12.1', @a.config.interfaces['e0'][:address], 'the running file stays'
    @c.discard
    a, = commit_refused('set interfaces e0 passive true')
    assert_equal ['interfaces e0 passive: a passive interface has no socket, and the sockets are opened once, at start'], a[:errors]
  end

  def commit_refused(*lines)
    @c.load('lines' => lines)
    @c.commit
  end

  # The file as eigrpd reads it, defaults filled in: a default written
  # out is no change to refuse.
  def test_a_default_written_out_is_no_restart
    a = commit('set socket @eigrp4rd', 'set interfaces e0 passive false')
    assert_equal [true, []], a.values_at(:ok, :errors)
  end

  def test_a_file_eigrp4rd_cannot_read_is_refused
    a, = commit_refused('set as 0')
    assert_equal [false, ['as is an integer from 1 to 65535, not 0'], ['set as 0']], a.values_at(:ok, :errors, :changes)
    a, = commit_refused('set redistribute static')
    assert_equal ['redistribute is not built yet (a later step)'], a[:errors]
  end

  def test_nothing_to_commit
    assert_equal [{ ok: true, errors: [], warnings: [], changes: [] }, []], @c.commit
    assert_empty @c.history
  end

  def test_history_and_rollback
    commit('set hello_interval 2', comment: 'faster')
    commit('set hello_interval 3')
    assert_equal [[nil, 1], ['faster', 1]], @c.history.map { _1.values_at(:comment, :changes) }
    assert_equal({ rollback: 2, changed: true }, @c.rollback('number' => 2))
    assert_equal ['set hello_interval 1'], @c.compare
    assert_equal({ rollback: 0, changed: false }, @c.rollback)
    e = assert_raise(ArgumentError) { @c.rollback('number' => 3) }
    assert_equal 'rollback 3 does not exist: this eigrp4rd has 0 to 2', e.message
  end

  def test_history_keeps_twenty
    22.times { |i| commit("set hello_interval #{i + 2}") }
    assert_equal 20, @c.history.size
    assert_raise(ArgumentError) { @c.rollback('number' => 21) }
  end

  def test_the_running_file_in_both_forms
    commit('set interfaces e0 delay 20')
    assert_match(/^  e0:\n    address: 10.0.12.1\/24\n    delay: 20$/, @c.configuration)
    assert_include @c.configuration({ 'format' => 'set' }).lines, "set interfaces e0 delay 20\n"
    @c.load('lines' => ['set hello_interval 4'])
    assert_match(/^hello_interval: 4$/, @c.configuration({ 'candidate' => true }))
    assert_match(/^hello_interval: 1$/, @c.configuration)
  end

  def test_sighup_is_replace_and_commit
    tree = @a.config.tree.merge('hello_interval' => 2)
    a, = @c.reload(tree)
    assert_equal [true, ['set hello_interval 2']], a.values_at(:ok, :changes)
    assert_equal ['SIGHUP'], @c.history.map { _1[:comment] }
  end
end
