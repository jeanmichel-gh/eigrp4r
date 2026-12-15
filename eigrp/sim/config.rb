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

require 'yaml'
require 'eigrp/daemon/config'

module EIGRP
  module Sim
    # eigrp4r-sim's file: eigrp4rd's, less what an injector has no use
    # for, and the address of its HTTP API.
    #
    #   as: 100
    #   interfaces:
    #     eth1: { address: 10.0.1.2/24 }    # bandwidth, delay, mtu: as eigrp4rd's
    #   api: 127.0.0.1:8080                 # the loopback by default
    #
    # k, hello_interval, hold_time and sia_time are eigrp4rd's. Each
    # interface gets a raw socket; a neighbor runs there only once
    # POST /api/neighbor starts it, so no interface is passive. eigrp4rd's
    # socket, max_paths and kernel_metric are refused by name: the
    # injector has no API socket, installs nothing and runs one neighbor
    # per interface.
    class Config
      Error = Daemon::Config::Error

      KEYS = %w[as k hello_interval hold_time sia_time interfaces api].freeze
      DAEMON_KEYS = %w[socket max_paths kernel_metric].freeze
      DEFAULT_API = '127.0.0.1:8080'

      attr_reader :api

      def self.load(path) = new(Daemon::Config.read(path))

      def initialize(hash)
        raise Error, 'the file is not a YAML mapping' unless hash.is_a?(Hash)

        h = hash.transform_keys(&:to_s)
        daemon = h.keys & DAEMON_KEYS
        raise Error, "#{daemon.join(', ')}: that is eigrp4rd's file; eigrp4r-sim takes #{KEYS.join(', ')}" unless daemon.empty?

        unknown = h.keys - KEYS
        raise Error, "unknown key #{unknown.join(', ')}; eigrp4r-sim's file takes #{KEYS.join(', ')}" unless unknown.empty?

        @api = (h.delete('api') || DEFAULT_API).to_s
        @daemon = Daemon::Config.new(h)
        passive = @daemon.passive
        raise Error, "#{passive.join(', ')}: an injector's interface is not passive; leave it out" unless passive.empty?
      end

      def as = @daemon.as
      def k = @daemon.k
      def interfaces = @daemon.interfaces

      # The options of a Router (a Behaviour) on +name+ alone.
      def router_options(name)
        i = interfaces.fetch(name)
        @daemon.router_options.except(:passive, :max_paths)
               .merge(interfaces: { name => i.slice(:address, :bandwidth, :delay, :mtu) },
                      auth: @daemon.auth.slice(name))
      end

      def to_hash = @daemon.to_hash.except(:socket, :max_paths, :kernel_metric).merge(api: @api)
    end
  end
end
