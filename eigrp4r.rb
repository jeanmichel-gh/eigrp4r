#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of EIGRP4R.
# SPDX-License-Identifier: BSD-2-Clause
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
