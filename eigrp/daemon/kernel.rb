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

require 'eigrp/daemon/netlink'

module EIGRP
  module Daemon
    # Keeps the kernel's protocol 192 routes in line with what DUAL
    # installs (Router#kernel), as ospfd's Fib::Manager keeps its own.
    #
    # - Changes first, each a replace of a route already ours or an add
    #   of a new one, so traffic never sees a hole; deletes last.
    # - An add is refused when another protocol has a route to the prefix
    #   at our metric: that route stays, ours is not in, and the refusal
    #   is noted and tried again on the next sync.
    # - start deletes protocol 192 routes left by an eigrp4rd before this
    #   one; stop deletes ours. No other protocol's route is touched.
    #
    # Each method answers notes, [level, message, data], for the events.
    class Kernel
      attr_reader :metric, :installed, :failed

      def initialize(netlink:, metric:)
        @netlink = netlink
        @metric = metric
        @installed = {}
        @failed = {}
      end

      def start
        @netlink.dump.map do |r|
          @netlink.delete(r)
          [:info, "#{r.prefix} left by an eigrp4rd before: deleted", { prefix: r.prefix }]
        end
      end

      # want: { prefix => [[via, interface], ...] }
      def sync(want)
        notes = []
        want.each do |prefix, hops|
          next if @installed[prefix] == hops

          route = Netlink::Route.new(prefix, hops, @metric)
          begin
            @installed.key?(prefix) ? @netlink.replace(route) : @netlink.add(route)
            @installed[prefix] = hops
            notes << [:info, "#{prefix} in the kernel", { prefix: prefix }] if @failed.delete(prefix)
          rescue Netlink::Error => e
            notes << [:warn, "#{prefix} not in the kernel: #{e.message}", { prefix: prefix }] unless @failed[prefix] == e.message
            @failed[prefix] = e.message
          end
        end
        (@installed.keys - want.keys).each { notes.concat(remove(_1)) }
        @failed.select! { |prefix, _| want.key?(prefix) }
        notes
      end

      # Our routes moved to a new metric: each added at it, then deleted
      # at the old one, so traffic never sees a hole.
      def remetric(metric)
        old = @metric
        @metric = metric
        return [] if metric == old

        @failed.clear
        @installed.keys.flat_map do |prefix|
          notes = []
          begin
            @netlink.add(Netlink::Route.new(prefix, @installed[prefix], metric))
          rescue Netlink::Error => e
            @installed.delete(prefix)
            @failed[prefix] = e.message
            notes << [:warn, "#{prefix} not in the kernel: #{e.message}", { prefix: prefix }]
          end
          begin
            @netlink.delete(Netlink::Route.new(prefix, [], old))
          rescue Netlink::Error => e
            notes << [:warn, "#{prefix} at #{old} could not be deleted: #{e.message}", { prefix: prefix }]
          end
          notes
        end
      end

      def stop
        @failed.clear
        @installed.keys.flat_map { remove(_1) }
      end

      # The kernel's own view of our routes: { prefix => [[via, interface]] }.
      def view
        @netlink.dump.to_h { [_1.prefix, _1.next_hops] }
      end

      private

      def remove(prefix)
        @netlink.delete(Netlink::Route.new(prefix, [], @metric))
        @installed.delete(prefix)
        []
      rescue Netlink::Error => e
        [[:warn, "#{prefix} could not be deleted: #{e.message}", { prefix: prefix }]]
      end
    end
  end
end
