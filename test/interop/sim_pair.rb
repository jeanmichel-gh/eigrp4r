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
require 'open3'
require 'rbconfig'
require_relative 'pair'

# Pair with eigrp4r-sim in b's namespace, in place of an eigrp4rd: its
# API is on b's loopback, so each call runs a Ruby inside b's namespace.
#
#   p = SimPair.new('sm')
#   p.start(:a)
#   p.start_sim
#   p.post('/api/neighbor', 'routes' => [{ 'prefix' => '198.18.0.0/24' }])
class SimPair < Pair
  API_PORT = 8080

  def close
    if @sim
      Process.kill('KILL', @sim) rescue nil
      Process.wait(@sim) rescue nil
    end
    super
  end

  # eigrp4r-sim on b's e0, HELLOs every second and a hold time of 3 s;
  # answers once its API does.
  def start_sim(**more)
    path = File.join(dir, 'sim.yml')
    File.write(path, JSON.generate({ 'as' => 100, 'hello_interval' => 1, 'hold_time' => 3,
                                     'api' => "127.0.0.1:#{API_PORT}",
                                     'interfaces' => { 'e0' => { 'address' => "#{ADDR[:b]}/24" } } }
                                     .merge(more.transform_keys(&:to_s))))
    @sim = spawn('ip', 'netns', 'exec', ns[:b], RbConfig.ruby, File.join(EXE, 'eigrp4r-sim'), '-f', path,
                 '--log', File.join(dir, 'sim.log'), err: File.join(dir, 'sim.err'))
    wait_for(10) { api('GET', '/api/status') } or raise "eigrp4r-sim does not answer: #{sim_log}"
  end

  # TERM: each neighbor says goodbye.
  def stop_sim
    Process.kill('TERM', @sim)
    Process.wait(@sim)
    @sim = nil
  end

  def sim_log = File.read(File.join(dir, 'sim.log')) rescue ''

  # One call: [status, answer], or nil while it does not answer.
  def api(method, path, body = nil) = calls([[method, path, body]], every: 0)&.first

  # A POST that must answer 200: its answer.
  def post(path, body = {})
    status, answer = api('POST', path, body)
    raise "#{path} #{body}: #{status} #{answer}" unless status == 200

    answer
  end

  # The same POST +count+ times, +every+ seconds apart, from one Ruby:
  # the answers.
  def repeat(path, body, count:, every:)
    calls([['POST', path, body]] * count, every: every).map do |status, answer|
      raise "#{path} #{body}: #{status} #{answer}" unless status == 200

      answer
    end
  end

  private

  def calls(list, every:) = SimPair.calls(ns[:b], list, every: every)

  # +list+'s calls, [method, path, body] each, to an eigrp4r-sim whose API
  # is on 127.0.0.1:API_PORT in network namespace +netns+, from one Ruby
  # inside it, +every+ seconds apart: [[status, answer], ...], or nil
  # while it does not answer. fault_matrix_frr_test.rb uses it too.
  def self.calls(netns, list, every:)
    script = <<~RUBY
      require 'net/http'
      require 'json'
      h = Net::HTTP.new('127.0.0.1', #{API_PORT})
      out = JSON.parse(#{JSON.generate(list).inspect}).each_with_index.map do |(method, path, body), i|
        sleep #{every} if i.positive?
        r = method == 'GET' ? h.get(path) : h.post(path, JSON.generate(body || {}), 'X-EIGRP4R' => 'routescope')
        [Integer(r.code), JSON.parse(r.body)]
      end
      print JSON.generate(out)
    RUBY
    out, status = Open3.capture2e('ip', 'netns', 'exec', netns, RbConfig.ruby, '-e', script)
    status.success? ? JSON.parse(out) : nil
  end
end
