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

# The entry point: requires the whole library.
require 'eigrp/version'
require 'eigrp/codec'
require 'eigrp/tlv'
require 'eigrp/packet'
require 'eigrp/auth'
require 'eigrp/validation'
require 'eigrp/fault'
require 'eigrp/runtime/clock'
require 'eigrp/runtime/scheduler'
require 'eigrp/neighbor'
require 'eigrp/transport'
require 'eigrp/metric'
require 'eigrp/dual'
require 'eigrp/router'
require 'eigrp/behaviour'
