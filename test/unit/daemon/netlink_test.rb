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
require 'eigrp/daemon/netlink'

# What eigrp4rd's Netlink refuses before it opens a socket. Its messages
# run against Linux in test/interop/kernel_test.rb.
class Netlink_Test < Test::Unit::TestCase
  include EIGRP::Daemon

  def test_protocol_192_by_default
    assert_equal 192, Netlink::PROTOCOL
  end

  def test_the_kernels_protocols_and_other_daemons_are_refused
    [0, 2, 4].each do |p|
      e = assert_raise(ArgumentError) { Netlink.new(protocol: p, socket: :unused) }
      assert_match(/is the kernel's own/, e.message)
    end
    { 186 => 'bgp', 187 => 'isis', 188 => 'ospf', 189 => 'rip', 89 => 'ospfd', 193 => 'ldp4rd' }.each do |p, who|
      e = assert_raise(ArgumentError) { Netlink.new(protocol: p, socket: :unused) }
      assert_equal "protocol #{p} is #{who}'s", e.message
    end
    assert_equal 200, Netlink.new(protocol: 200, socket: :unused).protocol
  end
end
