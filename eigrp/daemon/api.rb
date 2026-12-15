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

require 'json'
require 'socket'
require 'io/wait'
require 'eigrp/version'
require 'eigrp/daemon/config'
require 'eigrp/daemon/events'

module EIGRP
  module Daemon
    # eigrp4rd's control API: one JSON object per line over a Unix socket,
    # in each direction, as bgp4rd's, isisd's and vtep4rd's, so routescope
    # and the routers read it with the same one-line client:
    #
    #   -> {"id":1,"method":"show.topology","params":{"prefix":"10.9.0.0/24"}}
    #   <- {"id":1,"result":{...}}
    #   <- {"id":1,"error":"unknown method \"show.foo\"; this eigrp4rd answers ..."}
    #
    # The socket is abstract by default, "\0eigrp4rd", one per network
    # namespace: a second eigrp4rd in the namespace cannot bind it (InUse).
    #
    # Adapted from vtep4r's vxlan/daemon/api.rb. **A bad request must not
    # take the daemon down**: a line that is not JSON, JSON that is not an
    # object, a line longer than MAX_LINE, a method that raises and a
    # client that goes away are each answered or ignored, one connection
    # at a time. Every method runs on the Runner's loop.
    #
    # events.subscribe turns the connection into a stream, in bgp4rd's form:
    #
    #   -> {"id":2,"method":"events.subscribe","params":{"kinds":["neighbor"],"since":120}}
    #   <- {"id":2,"result":{"seq":131,"replayed":11,"kinds":["neighbor"]}}
    #   <- {"event":{"seq":121,"time":"...","level":"warn","kind":"neighbor",...}}
    #   <- {"keepalive":"2026-11-20T21:20:15.004Z","seq":131}
    #   -> {"id":3,"method":"events.unsubscribe"}
    #   <- {"id":3,"result":{"unsubscribed":true}}
    class Api
      MAX_LINE = 1 << 20
      MAX_CLIENTS = 32
      IDLE = 900
      KEEPALIVE = 15
      VERSION = 1

      # routescope docs/design/eigrp.md, "Its API". config.* is a candidate
      # and a commit, in the shapes of bgp4rd's (Candidate).
      METHODS = {
        'api.info' => ->(a, _p) { a.info },
        'show.topology' => ->(a, p) { a.on_core { |c| c.topology(p['prefix']&.to_s) } },
        'show.neighbors' => lambda { |a, p|
          a.on_core { |c| c.neighbors.select { p['address'].nil? || _1[:address] == p['address'] } }
        },
        'show.interfaces' => ->(a, _p) { a.on_core(&:interfaces) },
        'show.routes' => ->(a, _p) { a.on_core(&:routes) },
        'show.configuration' => ->(a, p, redact) { a.on_core { |c| c.candidate.configuration(p, redact: redact) } },
        'config.changed' => ->(a, p) { a.on_core { |c| c.candidate.changed?(p) } },
        'config.compare' => ->(a, p, redact) { a.on_core { |c| c.candidate.compare(p, redact: redact) } },
        'config.replace' => ->(a, p) { a.on_core { |c| c.candidate.replace(p) } },
        'config.load' => ->(a, p) { a.on_core { |c| c.candidate.load(p) } },
        'config.commit' => ->(a, p) { a.commit(p) },
        'config.discard' => ->(a, p) { a.on_core { |c| c.candidate.discard(p) } },
        'config.history' => ->(a, p) { a.on_core { |c| c.candidate.history(p) } },
        'config.rollback' => ->(a, p) { a.on_core { |c| c.candidate.rollback(p) } },
        'clear.neighbors' => ->(a, p) { a.clear(p) }
      }.freeze
      STREAM_METHODS = %w[events.subscribe events.unsubscribe].freeze
      # The methods that change eigrp4rd's state. The socket is abstract,
      # so no file permission keeps another user in the namespace out:
      # these are for allowed_uids only, by the connecting process's
      # credentials (SO_PEERCRED, unix(7)).
      PRIVILEGED = %w[clear.neighbors config.replace config.load config.commit config.discard
                      config.rollback].freeze
      # The methods that answer the configuration take a third argument,
      # true for a caller not in allowed_uids: an interface's
      # authentication key is then REDACTED (SetLines.redact). A commit
      # event carries its changes redacted, for every subscriber.

      class InUse < StandardError; end

      def self.names
        (METHODS.keys + STREAM_METHODS).sort
      end

      attr_reader :path
      # The Runner, which eigrp4rd sets once the socket is bound.
      attr_accessor :runner

      # path: the socket, "\0name" for an abstract one. allowed_uids: who
      # may call PRIVILEGED methods, root and eigrp4rd's own user unless
      # told.
      def initialize(runner, path:, logger: nil, keepalive: KEEPALIVE, allowed_uids: [0, Process.uid])
        @allowed = allowed_uids.uniq
        @runner = runner
        @path = path
        @logger = logger
        @keepalive = keepalive
        @clients = []
        @lock = Mutex.new
      end

      def shown_path
        @path.start_with?("\0") ? "@#{@path[1..]}" : @path
      end

      def start
        @server = begin
          UNIXServer.new(@path)
        rescue Errno::EADDRINUSE
          raise InUse, "another eigrp4rd answers on #{shown_path}"
        end
        # Only a socket this one bound is its to delete.
        @bound = true
        @thread = Thread.new { accept_loop }
        self
      end

      def stop
        @server.close if @server && !@server.closed?
        @thread&.join(2)
        @lock.synchronize { @clients.dup }.each { |c| c.close unless c.closed? }
        File.delete(@path) if @bound && !@path.start_with?("\0") && File.socket?(@path)
        @bound = false
        self
      end

      # peer_uid: the connecting process's user, or :internal for a call
      # from inside eigrp4rd.
      def handle(req, peer_uid: :internal)
        id = req['id']
        name = req['method'].to_s
        fn = METHODS[name] || (STREAM_METHODS.include?(name) && :stream)
        return { id: id, error: "unknown method #{name.inspect}; this eigrp4rd answers #{Api.names.join(', ')}" } unless fn
        if PRIVILEGED.include?(name) && peer_uid != :internal && !@allowed.include?(peer_uid)
          return { id: id, error: "#{name} changes eigrp4rd's state: it is for uid #{@allowed.join(' or ')}, " \
                                  "not #{peer_uid.inspect}" }
        end

        params = req['params'].is_a?(Hash) ? req['params'] : {}
        return { id: id, error: 'events.subscribe is a stream: send it on the socket' } if name == 'events.subscribe'
        return { id: id, result: { unsubscribed: false } } if name == 'events.unsubscribe'

        redact = peer_uid != :internal && !@allowed.include?(peer_uid)
        { id: id, result: fn.arity == 3 ? fn.call(self, params, redact) : fn.call(self, params) }
      rescue ArgumentError, KeyError, Config::Error => e
        { id: id, error: e.message }
      rescue StandardError => e
        log(:error, "api #{name}: #{e.class}: #{e.message}")
        { id: id, error: "internal error: #{e.class}" }
      end

      # The methods' bodies, public so METHODS can reach them.

      # The version, the methods and the event kinds, for routescope's
      # contract (routescope docs/design/api-contract.md).
      def info
        { version: EIGRP::VERSION, api: VERSION, methods: Api.names, event_kinds: Events::KINDS.map(&:to_s),
          event_seq: @runner.core.events.seq }
      end

      def on_core(&block)
        @runner.on_loop(&block)
      end

      # Resets one neighbor, or all; answers the addresses reset.
      def clear(p)
        @runner.on_loop do |c|
          cleared, sends = c.clear_neighbors(p['address']&.to_s)
          @runner.act(sends)
          { cleared: cleared }
        end
      end

      # Checks the candidate, or commits it; the sends go out.
      def commit(p)
        @runner.on_loop do |c|
          answer, sends = c.candidate.commit(p)
          @runner.act(sends)
          answer
        end
      end

      private

      def log(level, message)
        @logger&.call(level, message)
      end

      def accept_loop
        loop do
          client = @server.accept
          busy = @lock.synchronize { @clients.size >= MAX_CLIENTS ? true : (@clients << client && false) }
          if busy
            write(client, error: "too many connections (#{MAX_CLIENTS})")
            client.close
            next
          end
          Thread.new(client) do |c|
            serve(c)
          ensure
            @lock.synchronize { @clients.delete(c) }
            c.close unless c.closed?
          end
        end
      rescue IOError, Errno::EBADF
        nil
      end

      def serve(sock)
        # Unknown credentials are no one's: nil is never allowed.
        uid = begin
          sock.getpeereid.first
        rescue SystemCallError, NotImplementedError
          nil
        end
        while sock.wait_readable(IDLE)
          req = read_request(sock)
          next if req == :skip
          break if req.nil?

          if req['method'] == 'events.subscribe'
            stream(sock, req) or break
          else
            write(sock, handle(req, peer_uid: uid))
          end
        end
      rescue IOError, SystemCallError
        nil
      end

      def read_request(sock)
        line = sock.gets(MAX_LINE) or return nil
        unless line.end_with?("\n") || line.bytesize < MAX_LINE
          write(sock, error: "request longer than #{MAX_LINE} octets")
          return nil
        end
        req = JSON.parse(line)
        return req if req.is_a?(Hash)

        write(sock, error: 'a request is a JSON object')
        :skip
      rescue JSON::ParserError => e
        write(sock, error: "bad JSON: #{e.message[0, 120]}")
        :skip
      end

      def stream(sock, req)
        events = @runner.core.events
        params = req['params'].is_a?(Hash) ? req['params'] : {}
        sub = begin
          events.subscribe(kinds: params['kinds'] && Array(params['kinds']), since: params['since'])
        rescue ArgumentError, TypeError => e
          write(sock, id: req['id'], error: e.message)
          return true
        end
        write(sock, id: req['id'], result: { seq: events.seq, replayed: sub.replayed, kinds: sub.kinds&.map(&:to_s) })
        clock = @runner.clock
        quiet_since = clock.now
        loop do
          if sock.wait_readable(0)
            r = read_request(sock)
            return false if r.nil?
            next if r == :skip

            if r['method'] == 'events.unsubscribe'
              events.unsubscribe(sub)
              sub = nil
              write(sock, id: r['id'], result: { unsubscribed: true })
              return true
            end
            write(sock, id: r['id'], error: "#{r['method']} refused: this connection is streaming events; " \
                                            'send events.unsubscribe, or use another connection')
          end
          taken = sub.take(0.2)
          taken.each { |e| write(sock, event: e.to_h) }
          quiet_since = clock.now unless taken.empty?
          next unless clock.now - quiet_since >= @keepalive

          write(sock, keepalive: clock.wall.utc.strftime('%Y-%m-%dT%H:%M:%S.%LZ'), seq: events.seq)
          quiet_since = clock.now
        end
      ensure
        events.unsubscribe(sub) if sub
      end

      def write(sock, obj)
        sock.write("#{JSON.generate(obj)}\n")
      rescue IOError, SystemCallError
        nil
      end
    end
  end
end
