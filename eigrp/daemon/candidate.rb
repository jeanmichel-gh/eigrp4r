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

require 'time'
require 'eigrp/daemon/config'
require 'eigrp/daemon/set_lines'

module EIGRP
  module Daemon
    # eigrp4rd's config.* methods: a candidate beside the running file,
    # and a commit, with the nine shapes of bgp4rd's (bgp4r
    # docs/daemon.md), which routescope's Config pane reads. It runs on
    # the loop's thread, as every API call does.
    #
    # A commit sorts what changed into three, from the two files as
    # eigrp4rd reads them, defaults filled in:
    #
    # - live: a link's bandwidth, delay and MTU (DUAL's link cost change),
    #   the HELLO interval and Hold Time (from the next HELLO on), the
    #   active time (from the next destination to go Active), and the
    #   kernel metric (each route added at it, then deleted at the old),
    #   and an interface's authentication (from the next packet on: a
    #   neighbor whose key no longer checks goes at its Hold Time);
    # - reset: the AS, the K-values and max_paths. Every neighbor is
    #   reset with a goodbye, and our routes are out of the kernel until
    #   they are learned again. A check says so before;
    # - restart: the socket, and an interface added, removed, given
    #   another address or made passive or not. The commit is refused,
    #   naming each with its reason; the running file stays.
    class Candidate
      ROLLBACKS = 20

      RESTART = {
        socket: 'the API socket is bound once, at start, and this request came on it',
        added: 'the raw sockets are opened once, at start, one for each interface that is not passive',
        removed: 'the raw sockets are opened once, at start, one for each interface that is not passive',
        address: 'the neighbors know us by it, and its socket and connected network are set up once, at start',
        passive: 'a passive interface has no socket, and the sockets are opened once, at start'
      }.freeze

      RESET = {
        as: 'every HELLO carries it, and a neighbor in another AS is no neighbor',
        k: 'every HELLO carries them, and a neighbor with other K-values is no neighbor',
        max_paths: 'DUAL takes it once, when it is built'
      }.freeze

      def initialize(core)
        @core = core
        @running = core.config.tree
        @candidate = SetLines.deep_copy(@running)
        @previous = []
        @commits = []
      end

      # The running file, or the candidate: YAML, or set lines.
      # With +redact+, an interface's authentication key is REDACTED: the
      # answer to a client that may not change the configuration (Api).
      def configuration(p = {}, redact: false)
        p = params(p, %w[format candidate])
        tree = p['candidate'] == true ? @candidate : @running
        tree = SetLines.redact(tree) if redact
        p['format'].to_s == 'set' ? SetLines.to_set(tree).map { "#{_1}\n" }.join : SetLines.to_yaml(tree)
      end

      def changed?(p = {})
        params(p, [])
        !SetLines.compare(@running, @candidate).empty?
      end

      def compare(p = {}, redact: false)
        params(p, [])
        lines = SetLines.compare(@running, @candidate)
        redact ? SetLines.redact_lines(lines) : lines
      end

      # The candidate, from lines.
      def replace(p = {})
        edit(p) { |lines| SetLines.from_set(lines) }
      end

      # Lines on top of the candidate.
      def load(p = {})
        edit(p) { |lines| SetLines.apply(@candidate, lines) }
      end

      def discard(p = {})
        params(p, [])
        @candidate = SetLines.deep_copy(@running)
        { discarded: true, changed: false }
      end

      # Checks the candidate, or makes it the running file. Answers
      # [answer, sends], the sends for the sockets.
      def commit(p = {})
        p = params(p, %w[check comment])
        check = p['check'] == true
        changes = SetLines.compare(@running, @candidate)
        begin
          config = Config.new(@candidate)
        rescue Config::Error => e
          return [answer(false, [e.message], [], changes), []]
        end
        restart, reset = plan(@core.config, config)
        return [answer(false, restart, [], changes), []] unless restart.empty?

        warnings = reset.empty? ? [] : [reset_warning(reset, check)]
        return [answer(true, [], warnings, changes), []] if check
        return [answer(true, [], [], []), []] if changes.empty?

        sends = @core.reconfigure(config, reset: !reset.empty?)
        record(changes, p['comment'])
        @core.events.publish(:config, "commit#{" (#{p['comment']})" if p['comment']}: #{changes.size} " \
                                      "change#{'s' unless changes.size == 1}",
                             data: { changes: SetLines.redact_lines(changes), comment: p['comment'], warnings: warnings })
        [answer(true, [], warnings, changes), sends]
      end

      # The commits, newest first: row i is rollback i + 1's.
      def history(p = {})
        params(p, [])
        @commits.map(&:dup)
      end

      # An older file as the candidate: 0 the running one, 1 the one
      # before the last commit.
      def rollback(p = {})
        p = params(p, %w[number])
        n = p.fetch('number', 0)
        unless n.is_a?(Integer) && n.between?(0, @previous.size)
          raise ArgumentError, "rollback #{n.inspect} does not exist: this eigrp4rd has " \
                               "#{@previous.empty? ? 'only 0, the running configuration' : "0 to #{@previous.size}"}"
        end

        @candidate = SetLines.deep_copy(n.zero? ? @running : @previous[n - 1])
        { rollback: n, changed: changed? }
      end

      # SIGHUP: the file read again, as config.replace and config.commit.
      def reload(tree)
        @candidate = SetLines.deep_copy(tree)
        commit('comment' => 'SIGHUP')
      end

      private

      def edit(p)
        p = params(p, %w[lines])
        lines = p['lines'].is_a?(String) ? p['lines'].lines : Array(p['lines']).map(&:to_s)
        @candidate = yield(lines)
        { errors: [] }
      rescue SetLines::Error => e
        { errors: [e.message] }
      end

      # [restart reasons, reset keys], from the files as read.
      def plan(old, new)
        restart = []
        restart << "socket: #{RESTART[:socket]}" unless old.socket == new.socket
        (new.interfaces.keys - old.interfaces.keys).each { restart << "interface #{_1} added: #{RESTART[:added]}" }
        (old.interfaces.keys - new.interfaces.keys).each { restart << "interface #{_1} removed: #{RESTART[:removed]}" }
        (old.interfaces.keys & new.interfaces.keys).each do |name|
          o = old.interfaces[name]
          n = new.interfaces[name]
          restart << "interfaces #{name} address: #{RESTART[:address]}" unless o.values_at(:address, :length) == n.values_at(:address, :length)
          restart << "interfaces #{name} passive: #{RESTART[:passive]}" unless o[:passive] == n[:passive]
        end
        reset = RESET.keys.reject { old.public_send(_1) == new.public_send(_1) }
        [restart, reset]
      end

      def reset_warning(keys, check)
        why = keys.map { "#{_1}: #{RESET[_1]}" }.join('; ')
        if check
          "every neighbor would be reset, and our routes out of the kernel until they are learned again (#{why})"
        else
          "every neighbor was reset, and our routes are out of the kernel until they are learned again (#{why})"
        end
      end

      def record(changes, comment)
        @previous.unshift(@running)
        @previous.pop while @previous.size > ROLLBACKS
        @running = SetLines.deep_copy(@candidate)
        @commits.unshift({ time: @core.clock.wall.utc.iso8601(3), comment: comment, changes: changes.size })
        @commits.pop while @commits.size > ROLLBACKS
      end

      def answer(ok, errors, warnings, changes) = { ok: ok, errors: errors, warnings: warnings, changes: changes }

      def params(p, allowed)
        p = p.transform_keys(&:to_s)
        unknown = p.keys - allowed
        unless unknown.empty?
          raise ArgumentError, "unknown param #{unknown.join(', ')}; this method takes " \
                               "#{allowed.empty? ? 'none' : allowed.join(', ')}"
        end
        p
      end
    end
  end
end
