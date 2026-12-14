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
require 'ipaddr'
require 'eigrp/tlv'
require 'eigrp/auth'
require 'eigrp/daemon/set_lines'

module EIGRP
  module Daemon
    # eigrp4rd's file, YAML. Every key is checked here, before a socket
    # opens, and an unknown one is refused by name (the conventions,
    # part 6), so a typing slip never runs with a default.
    #
    #   as: 100
    #   interfaces:
    #     eth1: { address: 10.0.1.1/24 }
    #     eth2: { address: 10.0.2.1/24, bandwidth: 10000, delay: 100 }
    #     lo:   { address: 192.0.2.1/32, passive: true }
    #     eth3:
    #       address: 10.0.3.1/24
    #       authentication: { mode: md5, key: secret, key_id: 1 }
    #
    # Each interface runs EIGRP and its subnet is advertised as connected.
    # A passive one forms no neighbors and opens no socket; its subnet is
    # still advertised. bandwidth is in kb/s and delay in tens of
    # microseconds, as RFC 7868 5.6.1 and FRR's interface commands take
    # them. authentication is md5 or hmac-sha-256 with its key, as FRR's
    # `ip authentication mode eigrp` and key chain take them; key_id is
    # 1 for md5 and 0 for hmac-sha-256 by default, as FRR sends them
    # (eigrp/auth.rb, docs/authentication.md).
    class Config
      class Error < StandardError; end

      TOP = %w[socket as k hello_interval hold_time sia_time max_paths kernel_metric interfaces].freeze
      INTERFACE = %w[address bandwidth delay mtu passive authentication].freeze
      AUTHENTICATION = %w[mode key key_id].freeze
      # Keys of eigrp.md that a later step builds: named, so the refusal
      # says when, not only that.
      LATER = {
        'authentication' => 'built under each interface',
        'redistribute' => 'a later step', 'neighbors' => 'a later step'
      }.freeze
      DEFAULT_SOCKET = '@eigrp4rd'
      DEFAULTS = { bandwidth: 100_000, delay: 10, mtu: 1500 }.freeze

      # tree: the file as given, every key a String, for config.*.
      attr_reader :tree, :socket, :as, :k, :hello_interval, :hold_time, :sia_time, :max_paths, :kernel_metric, :interfaces

      def self.load(path) = new(read(path))

      # The file's mapping, unchecked.
      def self.read(path)
        YAML.safe_load(File.read(path), filename: path) || {}
      rescue Psych::SyntaxError, SystemCallError => e
        raise Error, e.message
      end

      def self.socket_path(name)
        name.start_with?('@') ? "\0#{name[1..]}" : name
      end

      def initialize(hash = {})
        raise Error, 'the file is not a YAML mapping' unless hash.is_a?(Hash)

        @tree = SetLines.deep_copy(hash)
        h = @tree
        refuse(h.keys - TOP, 'key')
        @socket = (h['socket'] || DEFAULT_SOCKET).to_s
        @as = integer(h['as'] || raise(Error, 'as is needed: the autonomous system, 1 to 65535'), 'as', 1, 65_535)
        @k = parse_k(h.fetch('k', TLV::Parameter::DEFAULT_K))
        @hello_interval = number(h.fetch('hello_interval', 5), 'hello_interval', 0.1, 65_535)
        @hold_time = integer(h.fetch('hold_time', 15), 'hold_time', 1, 65_535)
        @sia_time = number(h.fetch('sia_time', 180), 'sia_time', 1, 65_535)
        @max_paths = integer(h.fetch('max_paths', 4), 'max_paths', 1, 32)
        # The kernel's priority for our routes: below rip4rd's 120, so a
        # node running both prefers EIGRP (eigrp.md, "The daemon").
        @kernel_metric = integer(h.fetch('kernel_metric', 90), 'kernel_metric', 1, 0xffff_ffff)
        @interfaces = parse_interfaces(h['interfaces'] || raise(Error, 'interfaces is needed'))
      end

      # The interfaces that form neighbors.
      def active = @interfaces.reject { _2[:passive] }.keys

      def passive = @interfaces.select { _2[:passive] }.keys

      # Each interface's subnet, as Dual#connect takes it.
      def networks
        @interfaces.to_h { |name, i| [name, "#{IPAddr.new("#{i[:address]}/#{i[:length]}")}/#{i[:length]}"] }
      end

      def router_options
        { as: @as, k: @k, sia_time: @sia_time, max_paths: @max_paths, passive: passive,
          hello_interval: @hello_interval, hold_time: @hold_time, auth: auth,
          interfaces: @interfaces.transform_values { _1.slice(:address, :bandwidth, :delay, :mtu) } }
      end

      # { name => Auth } for the interfaces that authenticate.
      def auth = @interfaces.filter_map { |name, i| [name, i[:authentication]] if i[:authentication] }.to_h

      def to_hash
        { socket: @socket, as: @as, k: @k, hello_interval: @hello_interval, hold_time: @hold_time,
          sia_time: @sia_time, max_paths: @max_paths, kernel_metric: @kernel_metric,
          interfaces: @interfaces.transform_values { |i| shown(i) } }
      end

      # An interface as answered: its key never.
      def shown(i)
        h = i.except(:length, :authentication).merge(address: "#{i[:address]}/#{i[:length]}")
        a = i[:authentication]
        a ? h.merge(authentication: { mode: a.mode, key_id: a.key_id }) : h
      end

      private

      def refuse(keys, what)
        return if keys.empty?

        later, unknown = keys.partition { LATER.key?(_1) }
        unless later.empty?
          raise Error, "#{later.first} goes under an interface, not at the top" if later.first == 'authentication'

          raise Error, "#{later.first} is not built yet (#{LATER[later.first]})"
        end

        raise Error, "unknown #{what}#{'s' if unknown.size > 1} #{unknown.join(', ')}"
      end

      def parse_interfaces(value)
        raise Error, "interfaces is a mapping of name to settings, not #{value.inspect}" unless value.is_a?(Hash) && !value.empty?

        value.to_h do |name, v|
          name = name.to_s
          raise Error, "interface #{name} is a mapping with an address, not #{v.inspect}" unless v.is_a?(Hash)

          i = v.transform_keys(&:to_s)
          refuse(i.keys - INTERFACE, "key of interface #{name}")
          address, length = parse_address(i['address'], name)
          [name, { address: address, length: length,
                   bandwidth: integer(i.fetch('bandwidth', DEFAULTS[:bandwidth]), "#{name} bandwidth", 1, 10**7),
                   delay: integer(i.fetch('delay', DEFAULTS[:delay]), "#{name} delay", 1, 0xffff_ffff / 256),
                   mtu: integer(i.fetch('mtu', DEFAULTS[:mtu]), "#{name} mtu", 68, 0xff_ffff),
                   passive: boolean(i.fetch('passive', false), "#{name} passive"),
                   authentication: parse_authentication(i['authentication'], name) }.compact]
        end
      end

      def parse_authentication(value, name)
        return nil if value.nil?
        # The value is never echoed: it may be the key.
        raise Error, "#{name} authentication is a mapping with a mode and a key, not a #{value.class}" unless value.is_a?(Hash)

        a = value.transform_keys(&:to_s)
        refuse(a.keys - AUTHENTICATION, "key of #{name} authentication")
        type = Auth::MODES[a['mode']] or
          raise Error, "#{name} authentication mode is #{Auth::MODES.keys.join(' or ')}, not #{a['mode'].inspect}"
        key = a['key']
        raise Error, "#{name} authentication key is a non-empty string" unless key.is_a?(String) && !key.empty?

        key_id = a.key?('key_id') ? integer(a['key_id'], "#{name} authentication key_id", 0, 0xffff_ffff) : nil
        Auth.new(type: type, key: key, key_id: key_id)
      end

      def parse_address(value, name)
        raise Error, "interface #{name} needs an address, as 10.0.1.1/24" if value.nil?

        text, length = value.to_s.split('/', 2)
        a = IPAddr.new(text)
        raise Error, "interface #{name}: #{value.inspect} is not IPv4" unless a.ipv4?
        raise Error, "interface #{name}: #{value.inspect} needs its prefix length, as 10.0.1.1/24" unless length

        [a.to_s, integer(Integer(length, exception: false) || length, "#{name} prefix length", 0, 32)]
      rescue IPAddr::InvalidAddressError
        raise Error, "interface #{name}: #{value.inspect} is not an IPv4 address"
      end

      def parse_k(value)
        unless value.is_a?(Array) && value.size == 6
          raise Error, "k is six integers, K1 to K6, not #{value.inspect}"
        end

        value.each_with_index.map { |v, i| integer(v, "K#{i + 1}", 0, 255) }
      end

      def integer(value, what, min, max)
        unless value.is_a?(Integer) && value.between?(min, max)
          raise Error, "#{what} is an integer from #{min} to #{max}, not #{value.inspect}"
        end

        value
      end

      def number(value, what, min, max)
        unless value.is_a?(Numeric) && value.between?(min, max)
          raise Error, "#{what} is a number of seconds from #{min} to #{max}, not #{value.inspect}"
        end

        value
      end

      def boolean(value, what)
        raise Error, "#{what} is true or false, not #{value.inspect}" unless [true, false].include?(value)

        value
      end
    end
  end
end
