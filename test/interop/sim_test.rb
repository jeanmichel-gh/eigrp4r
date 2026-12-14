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
require 'json'
require 'open3'
require 'rbconfig'
require_relative 'pair'

# eigrp4r-sim on raw sockets against eigrp4rd, each in a network
# namespace: a neighbor with a route, a fault, a behaviour, and the
# goodbye at TERM. Root, as the interop tier; EIGRP4R_REQUIRE_FRR makes a
# run that cannot fail.
class Sim_Interop_Test < Test::Unit::TestCase
  ADDR = Pair::ADDR
  ROUTE = '198.18.0.0/24'
  API = '127.0.0.1:8080'

  def setup
    if (why = Pair.missing)
      flunk "EIGRP4R_REQUIRE_FRR is set, and the interop tier cannot run: #{why}" if ENV['EIGRP4R_REQUIRE_FRR']
      omit(why)
    end
    @pair = Pair.new('sm')
  end

  def teardown
    if @sim
      Process.kill('KILL', @sim) rescue nil
      Process.wait(@sim) rescue nil
    end
    @pair&.close
  end

  def start_sim
    path = File.join(@pair.dir, 'sim.yml')
    File.write(path, JSON.generate('as' => 100, 'hello_interval' => 1, 'hold_time' => 3, 'api' => API,
                                   'interfaces' => { 'e0' => { 'address' => "#{ADDR[:b]}/24" } }))
    @sim = spawn('ip', 'netns', 'exec', @pair.ns[:b], RbConfig.ruby, File.join(Pair::EXE, 'eigrp4r-sim'), '-f', path,
                 '--log', File.join(@pair.dir, 'sim.log'), err: File.join(@pair.dir, 'sim.err'))
    assert @pair.wait_for(10) { api('GET', '/api/status') }, "the sim answers: #{sim_log}"
  end

  # One call to the sim's API, from inside its namespace: [status, answer],
  # or nil while it does not answer.
  def api(method, path, body = nil)
    script = <<~RUBY
      require 'net/http'
      h = Net::HTTP.new('127.0.0.1', #{API.split(':').last})
      r = #{method == 'GET' ? "h.get(#{path.inspect})" : "h.post(#{path.inspect}, #{JSON.generate(body || {}).inspect}, 'X-EIGRP4R' => 'routescope')"}
      print r.code, ' ', r.body
    RUBY
    out, status = Open3.capture2e('ip', 'netns', 'exec', @pair.ns[:b], RbConfig.ruby, '-e', script)
    return nil unless status.success?

    code, json = out.split(' ', 2)
    [Integer(code), JSON.parse(json)]
  end

  def post(path, body = {})
    status, answer = api('POST', path, body)
    assert_equal 200, status, "#{path}: #{answer}"
    answer
  end

  def sim_log = File.read(File.join(@pair.dir, 'sim.log')) rescue ''

  def neighbor = @pair.cli(:a, 'show.neighbors')&.find { _1['address'] == ADDR[:b] }

  def test_the_sim_against_eigrp4rd
    @pair.start(:a)
    start_sim
    post('/api/neighbor', 'routes' => [{ 'prefix' => ROUTE, 'delay' => 100 }])
    assert @pair.wait_for(10) { neighbor&.fetch('state') == 'up' }, "no neighbor: #{@pair.log(:a)}"
    installed = @pair.wait_for(10) { @pair.routes(:a, 'proto', '192').find { _1.start_with?(ROUTE) } }
    assert_equal "#{ROUTE} via #{ADDR[:b]} dev e0 metric 90", installed, @pair.routes(:a).join("\n")
    assert_equal 53_760, @pair.cli(:a, 'show.topology', "prefix=#{ROUTE}").first['fd']

    answer = post('/api/fault', 'case' => 'duplicate')
    assert_equal 'discard_and_ack', answer['expect']
    assert @pair.wait_for(5) { @pair.log(:a).include?("duplicate: sequence #{answer['sequences'].first}") },
           @pair.log(:a)

    post('/api/behave', 'name' => 'silent', 'after' => 0)
    assert @pair.wait_for(8) { @pair.log(:a).include?("#{ADDR[:b]} on e0 down: hold_time_expired") }, @pair.log(:a)
    post('/api/stop', 'script' => true)
    assert @pair.wait_for(10) { neighbor&.fetch('state') == 'up' }, 'up again once its HELLOs come back'

    Process.kill('TERM', @sim)
    Process.wait(@sim)
    @sim = nil
    assert @pair.wait_for(5) { @pair.log(:a).include?("#{ADDR[:b]} on e0 down: goodbye") }, @pair.log(:a)
    assert_match(/eigrp4r-sim stopping/, sim_log)
  end
end
