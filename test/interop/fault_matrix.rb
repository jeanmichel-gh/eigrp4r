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

# docs/fault-matrix.md, from what test/interop/fault_matrix_test.rb
# measured: each entry of EIGRP::Fault and each EIGRP::Behaviour sent
# from eigrp4r-sim to a receiver, against what RFC 7868 expects. One
# receiver today, eigrp4rd; FRR's eigrpd is step 10's column
# (routescope docs/design/eigrp.md, "Tests").
module FaultMatrix
  module_function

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

  RECEIVERS = { eigrp4rd: 'eigrp4rd' }.freeze

  # Where eigrp4rd parts from the RFC today, and why: its cell is bold,
  # with the reason, and the test does not hold it to the RFC there.
  KNOWN = { auth_mismatch: 'eigrp4rd checks no authentication until step 7' }.freeze

  def render(rows, behaviours, versions:, date:, kernel:, known: {})
    lines = []
    lines << '# The fault matrix'
    lines << ''
    lines << 'What each receiver does with each crafted packet of `EIGRP::Fault` and'
    lines << 'each `EIGRP::Behaviour` (`docs/faults.md`), sent by `eigrp4r-sim`'
    lines << '(`docs/sim.md`), against what RFC 7868 expects.'
    lines << ''
    lines << "**Generated** by `test/interop/fault_matrix_test.rb` on #{date}, Linux #{kernel},"
    lines << "#{versions}. Do not edit it by hand; run again, as root:"
    lines << ''
    lines << '```sh'
    lines << 'sudo EIGRP4R_MATRIX_DOC=docs/fault-matrix.md ruby -I. test/interop/fault_matrix_test.rb'
    lines << '```'
    lines << ''
    lines << 'eigrp4r-sim and the receiver are each in a network namespace of'
    lines << '`test/interop/pair.rb`, on one link. For each entry the sim forms a new'
    lines << 'adjacency with the receiver, HELLOs every second and a hold time of 3 s,'
    lines << 'then sends the entry with the packets it needs first. What the receiver'
    lines << 'did is read on the wire, as the sim saw it:'
    lines << ''
    lines << '- **A HELLO entry**: the sim goes silent and sends only the entry, every'
    lines << '  half second for 6 s, twice its hold time. Only a HELLO the receiver'
    lines << '  takes restarts its hold timer: **kept up**, or **went down** with the'
    lines << "  receiver's reason."
    lines << "- **An UPDATE entry**: whether the receiver took the entry's route, and"
    lines << '  whether it acknowledged the entry. "Acknowledged again" is a second'
    lines << '  acknowledgment of a number already acknowledged.'
    lines << ''
    lines << 'eigrp4rd also names the findings it logged. A cell in bold differs from'
    lines << 'what the RFC expects. "record" is where the RFC gives the receiver no'
    lines << 'action: the matrix records what it does.'
    lines << ''
    lines << "| Case | What | RFC expects | #{RECEIVERS.values.join(' | ')} |"
    lines << "| --- | --- | --- |#{' --- |' * RECEIVERS.size}"
    rows.each do |r|
      cells = RECEIVERS.keys.map { |k| cell(r[:expect], r[k], known[r[:name]]) }
      lines << "| `#{r[:name]}` | #{r[:description]} | #{r[:expect]} (#{r[:rfc]}) | #{cells.join(' | ')} |"
    end
    lines << ''
    lines << '## Behaviours'
    lines << ''
    lines << 'Each behaviour runs as the neighbor of a new adjacency, as'
    lines << '`docs/faults.md` describes it. The receiver runs with an active time'
    lines << 'of 4 s, so stuck in active comes within seconds. Each cell is what the'
    lines << 'receiver did, read from the sim and from its log.'
    lines << ''
    lines << "| Behaviour | What | RFC expects | #{RECEIVERS.values.join(' | ')} |"
    lines << "| --- | --- | --- |#{' --- |' * RECEIVERS.size}"
    behaviours.each do |b|
      lines << "| `#{b[:name]}` | #{b[:description]} | #{b[:expect]} (#{b[:rfc]}) | " \
               "#{RECEIVERS.keys.map { b[_1] }.join(' | ')} |"
    end
    lines << ''
    differ = rows.flat_map do |r|
      RECEIVERS.filter_map { |k, label| "#{label} on `#{r[:name]}`" if r[k] && agrees?(r[:expect], r[k]) == false }
    end
    lines << if differ.empty?
               'Every receiver does what the RFC expects with every entry it was sent.'
             else
               "Differs from the RFC: #{differ.join(', ')}."
             end
    "#{lines.join("\n")}\n"
  end
end
