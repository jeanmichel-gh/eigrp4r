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

module EIGRP
  module Daemon
    # eigrp4rd's one thread: it owns the Core, so no lock guards the
    # protocol state, as ldp4r's and bfd4r's Runner. The sockets' threads
    # and the API only push work here. The loop waits on its queue until
    # the next timer, never sleeps, then runs what came and what is due.
    #
    # Jobs: [:packet, interface, source, multicast, payload],
    # [:call, block, reply] and [:stop].
    class Runner
      attr_reader :core, :clock

      # io: the sockets (Io), or anything that answers act. logger:
      # (level, message), for a job that raised.
      def initialize(core:, io:, logger: ->(_l, _m) {})
        @log = logger
        @core = core
        @io = io
        @clock = core.clock
        @queue = Thread::Queue.new
        @thread = nil
      end

      def push(item) = @queue.push(item)

      def start
        @thread = Thread.new { run }
        self
      end

      # Says goodbye on every interface, then stops the loop.
      def stop
        on_loop { |c| act(c.stop) } if running?
        @queue.push([:stop])
        @thread&.join(2) || @thread&.kill
        @thread = nil
        self
      end

      def running? = @thread&.alive? || false

      # Runs the block on the loop's thread with the Core, and answers
      # its value; an exception it raised is raised here.
      def on_loop(&block)
        return block.call(@core) if @thread.nil? || Thread.current == @thread

        reply = Thread::Queue.new
        @queue.push([:call, block, reply])
        ok, value = reply.pop
        ok ? value : raise(value)
      end

      def act(sends) = @io.act(sends)

      private

      def run
        loop do
          due = @core.next_due
          wait = due ? (due - @clock.now).clamp(0, 1.0) : 1.0
          job = @queue.pop(timeout: wait)
          while job
            return if job[0] == :stop

            guard(job) { work(job) }
            job = @queue.empty? ? nil : @queue.pop
          end
          guard([:tick]) { act(@core.tick) } if @core.next_due && @core.next_due <= @clock.now
        end
      end

      def guard(job)
        yield
      rescue StandardError => e
        what = job[0] == :packet ? "packet from #{job[2]} on #{job[1]}" : job[0].to_s
        @log.call(:error, "#{what}: #{e.class}: #{e.message}")
      end

      def work(job)
        case job[0]
        when :packet
          _, interface, source, multicast, payload = job
          act(@core.receive(interface, source, payload, multicast: multicast))
        when :call
          _, block, reply = job
          begin
            reply.push([true, block.call(@core)])
          rescue StandardError => e
            reply.push([false, e])
          end
        end
      end
    end
  end
end
