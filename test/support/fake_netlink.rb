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

# The kernel's main table in memory, as eigrp4rd's Netlink sees it: a
# route is its prefix and metric, an add refused (NLM_F_EXCL) when any
# protocol has that prefix at that metric, a replace only of our own.
class FakeNetlink
  Route = EIGRP::Daemon::Netlink::Route
  Error = EIGRP::Daemon::Netlink::Error

  attr_reader :table, :calls

  def initialize
    @table = {} # [prefix, metric] => [protocol, hops]
    @calls = []
  end

  # A route of another protocol, as `ip route add ... proto static`.
  def put(prefix, metric, protocol, hops = [['10.9.9.9', 'x']])
    @table[[prefix, metric]] = [protocol, hops]
  end

  def add(r)
    @calls << [:add, r.prefix]
    raise Error, "another route to #{r.prefix} with metric #{r.metric} is in the kernel" if @table.key?([r.prefix, r.metric])

    @table[[r.prefix, r.metric]] = [192, r.next_hops]
  end

  def replace(r)
    @calls << [:replace, r.prefix]
    return add(r) unless @table.key?([r.prefix, r.metric])
    raise Error, "#{r.prefix} is not ours" unless @table[[r.prefix, r.metric]][0] == 192

    @table[[r.prefix, r.metric]] = [192, r.next_hops]
  end

  def delete(r)
    @calls << [:delete, r.prefix]
    @table.delete([r.prefix, r.metric]) if @table.dig([r.prefix, r.metric], 0) == 192
  end

  def dump(protocols: [192])
    @table.filter_map { |(prefix, metric), (proto, hops)| Route.new(prefix, hops, metric) if protocols.include?(proto) }
  end

  def ours = dump.to_h { [_1.prefix, _1.next_hops] }

  def close = nil
end
