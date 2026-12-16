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

# docs/fault-matrix.md, from what the receivers' runs measured: each
# entry of EIGRP::Fault and each EIGRP::Behaviour sent from eigrp4r-sim
# to a receiver, against what RFC 7868 expects. Two receivers, each its
# own run, its column kept in docs/fault-matrix.json:
#
# - eigrp4rd, test/interop/fault_matrix_test.rb, on every pull request,
#   held to the RFC but where KNOWN says why not;
# - FRR's eigrpd, test/interop/fault_matrix_frr_test.rb, step 10
#   (routescope docs/design/eigrp.md, "Tests"): it records, and holds
#   FRR to nothing; a cell that differs is in bold.
#
# Each run saves its own column and renders the document from them all.
module FaultMatrix
  module_function

  DOCS = File.expand_path('../../docs', __dir__)
  STORE = File.join(DOCS, 'fault-matrix.json')
  DOC = File.join(DOCS, 'fault-matrix.md')

  RECEIVERS = { eigrp4rd: 'eigrp4rd', frr: 'FRR' }.freeze

  # The test that measures each column, and how it is run.
  RUNS = {
    eigrp4rd: ['test/interop/fault_matrix_test.rb',
               'sudo env "PATH=$PATH" EIGRP4R_MATRIX_DOC=1 ruby -I. test/interop/fault_matrix_test.rb'],
    frr: ['test/interop/fault_matrix_frr_test.rb',
          'sudo env "PATH=$PATH" EIGRP4R_MATRIX_DOC=1 EIGRP4R_FRR_IMAGE=quay.io/frrouting/frr:10.7.1 ' \
          'ruby -I. test/interop/fault_matrix_frr_test.rb']
  }.freeze

  # What a receiver did with an entry, on the wire, as eigrp4r-sim saw it:
  #
  # - a HELLO entry: the sim goes silent and sends only the entry, every
  #   half second for 6 s, twice its 3 s hold time. Only a HELLO taken
  #   restarts the hold timer: "kept up", or "went down: REASON".
  # - an UPDATE entry: whether the receiver took its route, and whether
  #   it acknowledged it.
  def taken?(outcome)
    outcome.start_with?('kept up') || outcome.start_with?('route taken')
  end

  # Does +outcome+ do what RFC 7868 expects? nil where it gives no
  # receiver action (record).
  def agrees?(expect, outcome)
    case expect
    when :discard, :drop, :ignore then !taken?(outcome) && !outcome.include?('; acknowledged')
    when :no_adjacency then outcome.start_with?('went down')
    when :discard_and_ack then outcome.include?('acknowledged again')
    end
  end

  def cell(expect, outcome, known)
    return outcome if outcome.nil? || outcome.start_with?('not run')

    agrees?(expect, outcome) == false ? "**#{outcome}**#{" (#{known})" if known}" : outcome
  end

  # Where eigrp4rd parts from the RFC today, and why: its cell is bold,
  # with the reason, and the test does not hold it to the RFC there.
  KNOWN = {}.freeze

  # Each receiver's last run: {"eigrp4rd" => {"date", "kernel",
  # "versions", "faults" => {name => cell}, "behaviours" => {...}}, ...}.
  def load
    File.exist?(STORE) ? JSON.parse(File.read(STORE)) : {}
  end

  # Saves +receiver+'s run and renders the document from every column.
  def save(receiver, run)
    store = load.merge(receiver.to_s => run)
    store = RECEIVERS.keys.map(&:to_s).select { store.key?(_1) }.to_h { [_1, store[_1]] }
    File.write(STORE, "#{JSON.pretty_generate(store)}\n")
    File.write(DOC, render(store))
  end

  def generated(store)
    RECEIVERS.filter_map do |k, label|
      run = store[k.to_s] or next
      "- #{label}: `#{RUNS[k][0]}` on #{run['date']}, Linux #{run['kernel']}, #{run['versions']}."
    end
  end

  def render(store, known: KNOWN)
    receivers = RECEIVERS.select { |k, _| store.key?(k.to_s) }
    lines = []
    lines << '# The fault matrix'
    lines << ''
    lines << 'What each receiver does with each crafted packet of `EIGRP::Fault` and'
    lines << 'each `EIGRP::Behaviour` (`docs/faults.md`), sent by `eigrp4r-sim`'
    lines << '(`docs/sim.md`), against what RFC 7868 expects.'
    lines << ''
    lines << '**Generated**, a column per receiver, each from its own run, kept in'
    lines << '`docs/fault-matrix.json`:'
    lines << ''
    lines.concat(generated(store))
    lines << ''
    lines << 'Do not edit it by hand; run a column again, as root:'
    lines << ''
    lines << '```sh'
    receivers.each_key { lines << RUNS[_1][1] }
    lines << '```'
    lines << ''
    lines << "eigrp4rd's column is held to the RFC on every pull request. FRR's"
    lines << 'records what FRR does and holds it to nothing (routescope'
    lines << "`docs/design/eigrp.md`, step 10). It runs on Mondays, on demand, and"
    lines << 'when the catalog, the behaviours, the sim or the matrix change'
    lines << '(`.github/workflows/frr-behaviour.yml`).'
    lines << ''
    lines << 'eigrp4r-sim and the receiver are each in a network namespace, on one'
    lines << 'link. For each entry the sim forms a new adjacency with the receiver,'
    lines << 'HELLOs every second and a hold time of 3 s, then sends the entry with'
    lines << 'the packets it needs first. What the receiver did is read on the wire,'
    lines << 'as the sim saw it, and from the receiver itself:'
    lines << ''
    lines << '- **A HELLO entry**: the sim goes silent and sends only the entry, every'
    lines << '  half second for 6 s, twice its hold time. Only a HELLO the receiver'
    lines << '  takes restarts its hold timer: **kept up**, or **went down** with the'
    lines << "  receiver's reason."
    lines << "- **An UPDATE entry**: whether the receiver took the entry's route, and"
    lines << '  whether it acknowledged the entry. "Acknowledged again" is a second'
    lines << '  acknowledgment of a number already acknowledged.'
    lines << ''
    lines << 'eigrp4rd also names the findings it logged; FRR logs none. A cell in'
    lines << 'bold differs from what the RFC expects. "record" is where the RFC gives'
    lines << 'the receiver no action: the matrix records what it does.'
    lines << ''
    lines << "| Case | What | RFC expects | #{receivers.values.join(' | ')} |"
    lines << "| --- | --- | --- |#{' --- |' * receivers.size}"
    EIGRP::Fault.names.each do |n|
      expect = EIGRP::Fault.expect(n)
      cells = receivers.keys.map do |k|
        cell(expect, store.dig(k.to_s, 'faults', n.to_s), (known[n] if k == :eigrp4rd))
      end
      lines << "| `#{n}` | #{EIGRP::Fault.description(n)} | #{expect} (#{EIGRP::Fault.rfc(n).sub('RFC 7868 ', '')}) | " \
               "#{cells.join(' | ')} |"
    end
    lines << ''
    lines << '## Behaviours'
    lines << ''
    lines << 'Each behaviour runs as the neighbor of a new adjacency, as'
    lines << '`docs/faults.md` describes it. eigrp4rd runs with an active time of'
    lines << "4 s, so stuck in active comes within seconds; FRR keeps its own. Each"
    lines << 'cell is what the receiver did, read from the sim and from the receiver.'
    lines << ''
    lines << "| Behaviour | What | RFC expects | #{receivers.values.join(' | ')} |"
    lines << "| --- | --- | --- |#{' --- |' * receivers.size}"
    EIGRP::Behaviour::SCRIPTS.each do |name, (does, expect, section)|
      lines << "| `#{name}` | #{does} | #{expect} (#{section}) | " \
               "#{receivers.keys.map { store.dig(_1.to_s, 'behaviours', name.to_s) }.join(' | ')} |"
    end
    lines << ''
    differ = EIGRP::Fault.names.flat_map do |n|
      receivers.filter_map do |k, label|
        outcome = store.dig(k.to_s, 'faults', n.to_s)
        "#{label} on `#{n}`" if outcome && agrees?(EIGRP::Fault.expect(n), outcome) == false
      end
    end
    lines << if differ.empty?
               'Every receiver does what the RFC expects with every entry it was sent.'
             else
               "Differs from the RFC: #{differ.join(', ')}."
             end
    "#{lines.join("\n")}\n"
  end
end
