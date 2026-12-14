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

require 'eigrp/version'
require 'eigrp/logging'
require 'eigrp/runtime/clock'
require 'eigrp/daemon/io'
require 'eigrp/daemon/runner'
require 'eigrp/sim/config'
require 'eigrp/sim/injector'
require 'eigrp/sim/http'

module EIGRP
  module Sim
    # The eigrp4r-sim program: reads its file, opens a raw socket on each
    # of its interfaces, runs the Injector on eigrp4rd's Runner, and
    # answers HTTP until INT or TERM, when each neighbor says goodbye.
    class Server
      USAGE = <<~TEXT
        Usage: eigrp4r-sim -f FILE [--api HOST:PORT] [--log FILE] [-d] [-v] [-h]

          -f, --file FILE     the injector's file: as, interfaces, api (eigrp/sim/config.rb)
              --api ADDR      the HTTP API, HOST:PORT or PORT (default: the file's, else
                              127.0.0.1:8080)
              --log FILE      where to log; - is standard output, the default
          -d, --debug         log at debug
          -v, --version       the version
          -h, --help          this help

        Its neighbors, faults and packets come from the API: GET /api lists it.
      TEXT

      def initialize(out = $stdout, err = $stderr)
        @out = out
        @err = err
      end

      # Runs until a signal, or until stop is pushed on the queue a test
      # gives; answers the exit status. open: Io's, for a test's sockets.
      # on_start: called with the Http once it listens.
      def start(argv, stop: nil, open: nil, on_start: nil)
        opts = parse(argv)
        return usage(0) if opts[:help]
        if opts[:version]
          @out.puts EIGRP::VERSION
          return 0
        end
        return usage(1) if opts[:error] || opts[:file].nil?

        config = Config.load(opts[:file])
        addr = Http.address(opts[:api] || config.api)
        logger = Logging.to_io(opts[:log] || '-', level: opts[:debug] ? :debug : :info)
        runner = nil
        io_options = { interfaces: config.interfaces.transform_values { _1[:address] },
                       push: ->(item) { runner.push(item) }, logger: logger }
        io_options[:open] = open if open
        io = Daemon::Io.new(**io_options)
        injector = Injector.new(config: config, clock: Runtime::MonotonicClock.new, out: ->(sends) { io.act(sends) })
        logs = log_events(injector.events, logger)
        runner = Daemon::Runner.new(core: injector, io: io, logger: logger)
        io.start
        runner.start
        http = Http.new(injector, bind: addr[:bind], port: addr[:port], logger: logger,
                                  on_loop: ->(&b) { runner.on_loop { b.call } }).start
        logger.call(:info, "eigrp4r-sim #{EIGRP::VERSION} AS #{config.as} on #{config.interfaces.keys.join(', ')}: " \
                           "API on http://#{addr[:bind]}:#{http.port}")
        on_start&.call(http)
        stop ? stop.pop : wait_for_signal
        logger.call(:info, 'eigrp4r-sim stopping')
        0
      rescue Config::Error, ArgumentError, SystemCallError => e
        @err.puts "eigrp4r-sim: #{e.message}"
        1
      ensure
        http&.stop
        runner&.stop
        io&.close
        flush_logs(logs)
      end

      private

      def log_events(events, logger)
        sub = events.subscribe
        Thread.new do
          loop { sub.take(1.0).each { |e| logger.call(e.level, "#{e.kind}: #{e.message}") } }
        end
      end

      def flush_logs(thread)
        thread&.join(0.2)
        thread&.kill
      end

      def wait_for_signal
        r, w = IO.pipe
        %w[INT TERM].each do |sig|
          Signal.trap(sig) do
            w.write_nonblock('x')
          rescue IOError, SystemCallError
            nil
          end
        end
        r.read(1)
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
          when '--api' then opts[:api] = value(argv, i += 1, opts)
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
