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

require 'socket'
require 'eigrp/version'
require 'eigrp/logging'
require 'eigrp/runtime/clock'
require 'eigrp/daemon/config'
require 'eigrp/daemon/core'
require 'eigrp/daemon/io'
require 'eigrp/daemon/netlink'
require 'eigrp/daemon/runner'
require 'eigrp/daemon/api'

module EIGRP
  module Daemon
    # eigrp4rd, the program: the file, the API's socket, the raw sockets
    # and the loop, around a Core. As ldp4r's Server.
    class Server
      USAGE = <<~TEXT
        Usage: eigrp4rd -f FILE [-s NAME] [--log FILE] [-d] [-v] [-h]

          -f, --file FILE     the router's file (eigrp/daemon/config.rb)
          -s, --socket NAME   the API socket (default: the file's, else $EIGRP4R_SOCKET,
                              else @eigrp4rd; @ is the abstract namespace)
              --log FILE      where to log; - is standard output, the default
          -d, --debug         log at debug
          -v, --version       the version
          -h, --help          this help

        One eigrp4rd per network namespace: a second one finds the
        namespace's lock held and exits with status 1, before opening a
        socket. SIGHUP reads FILE again, as config.replace and
        config.commit; INT and TERM stop it, with a goodbye.
      TEXT

      LOCK = "\0eigrp4r-proto-88"

      def initialize(out = $stdout, err = $stderr)
        @out = out
        @err = err
      end

      # stop: a Queue that ends the daemon when popped, for tests; else
      # INT or TERM. open: Io's socket opener, and netlink: the kernel's,
      # each replaced in tests.
      def start(argv, env = ENV, stop: nil, open: nil, netlink: nil)
        netlink_for = netlink ? -> { netlink } : -> { Netlink.new }
        opts = parse(argv)
        return usage(0) if opts[:help]
        if opts[:version]
          @out.puts EIGRP::VERSION
          return 0
        end
        return usage(1) if opts[:error] || opts[:file].nil?

        config = Config.load(opts[:file])
        lock = take_lock or return 1
        name = opts[:socket] || (config.socket unless config.socket == Config::DEFAULT_SOCKET) || env['EIGRP4R_SOCKET']
        path = Config.socket_path(name.nil? || name.empty? ? Config::DEFAULT_SOCKET : name)
        logger = Logging.to_io(opts[:log] || '-', level: opts[:debug] ? :debug : :info)
        api = Api.new(nil, path: path, logger: logger)
        begin
          api.start
        rescue Api::InUse => e
          @err.puts "eigrp4rd: #{e.message}"
          return 1
        end
        netlink = netlink_for.call
        core = Core.new(config: config, clock: Runtime::MonotonicClock.new, netlink: netlink)
        logs = log_events(core.events, logger)
        runner = nil
        io_options = { interfaces: config.active.to_h { [_1, config.interfaces[_1][:address]] },
                       push: ->(item) { runner.push(item) }, logger: logger }
        io_options[:open] = open if open
        io = Io.new(**io_options)
        runner = Runner.new(core: core, io: io, logger: logger)
        api.runner = runner
        io.start
        io.act(core.start)
        runner.start
        logger.call(:info, "eigrp4rd #{EIGRP::VERSION} AS #{config.as} on #{config.active.join(', ')} " \
                           "answers on #{api.shown_path}")
        stop ? stop.pop : wait_for_signals { reload(opts[:file], runner, logger) }
        logger.call(:info, 'eigrp4rd stopping')
        0
      rescue Config::Error, Netlink::Error, SystemCallError, ArgumentError => e
        @err.puts "eigrp4rd: #{e.message}"
        1
      ensure
        runner&.stop
        api&.stop
        io&.close
        flush_logs(logs)
        netlink&.close
        lock&.close
      end

      private

      def take_lock
        UNIXServer.new(LOCK)
      rescue Errno::EADDRINUSE
        @err.puts 'eigrp4rd: this network namespace has an eigrp4rd already (the lock @eigrp4r-proto-88 ' \
                  'is held); this one exits'
        nil
      end

      # Every event, as a log line, from a thread of its own.
      def log_events(events, logger)
        sub = events.subscribe
        Thread.new do
          loop { sub.take(1.0).each { |e| logger.call(e.level, "#{e.kind}: #{e.message}") } }
        end
      end

      # The last events, written before the logging thread goes.
      def flush_logs(thread)
        thread&.join(0.2)
        thread&.kill
      end

      # Until INT or TERM; a HUP is a reload, given to the block.
      def wait_for_signals
        r, w = IO.pipe
        { 'INT' => 'x', 'TERM' => 'x', 'HUP' => 'h' }.each do |sig, byte|
          Signal.trap(sig) do
            w.write_nonblock(byte)
          rescue IOError, SystemCallError
            nil
          end
        end
        loop do
          break unless r.read(1) == 'h'

          yield
        end
      end

      # SIGHUP: the file read again, then config.replace and
      # config.commit, so a reload is what a console's commit is.
      def reload(file, runner, logger)
        tree = Config.read(file)
        answer = runner.on_loop do |c|
          a, sends = c.candidate.reload(tree)
          runner.act(sends)
          a
        end
        if answer[:ok]
          logger.call(:info, "reload: #{answer[:changes].size} change(s)#{answer[:warnings].map { "; #{_1}" }.join}")
        else
          logger.call(:error, "reload refused, the running file stays: #{answer[:errors].join('; ')}")
        end
      rescue Config::Error, StandardError => e
        logger.call(:error, "reload failed, the running file stays: #{e.message}")
      end

      def usage(status)
        (status.zero? ? @out : @err).print USAGE
        status
      end

      def parse(argv)
        opts = {}
        i = 0
        while i < argv.size
          case argv[i]
          when '-f', '--file' then opts[:file] = value(argv, i += 1, opts)
          when '-s', '--socket' then opts[:socket] = value(argv, i += 1, opts)
          when '--log' then opts[:log] = value(argv, i += 1, opts)
          when '-d', '--debug' then opts[:debug] = true
          when '-v', '--version' then opts[:version] = true
          when '-h', '--help' then opts[:help] = true
          else opts[:error] = true
          end
          i += 1
        end
        opts
      end

      def value(argv, i, opts)
        argv[i] || (opts[:error] = true) && nil
      end
    end
  end
end
