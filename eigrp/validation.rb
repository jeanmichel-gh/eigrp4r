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

require 'ipaddr'
require 'eigrp/packet'

module EIGRP
  # Every receive rule, in one place (routescope
  # docs/design/protocol-conventions.md, part 2, and docs/design/eigrp.md,
  # "EIGRP::Validation").
  #
  # It runs only on what was received. Building and encoding are never
  # checked. A finding says what the sender got wrong, the RFC 7868
  # section, and what the RFC has the receiver do.
  #
  # Some rules need what only the receiver knows. Each is checked only
  # when the caller gives it:
  #
  #   as:            our autonomous system number; for as_mismatch
  #   vrids:         the virtual router IDs we serve; [0] when not given
  #   k:             our six K-values; for k_value_mismatch, on a HELLO
  #   auth:          false when no authentication is in use; an Auth,
  #                  whose digest is checked with source; or
  #                  { type: :md5 } or { type: :hmac_sha_256 }, the type
  #                  alone
  #   multicast:     true when the packet came to 224.0.0.10 or FF02::A
  #   source:        the IP source address; an IPv6 HELLO's must be
  #                  link-local
  #   last_sequence: the last sequence number taken from this neighbor;
  #                  for duplicate and out_of_order
  #   last_packet:   the packet taken under it, a Packet; with it, a
  #                  different packet under the same number is
  #                  sequence_reused, not a duplicate
  #   neighbor:      :pending or :up, the sender's state; for
  #                  update_from_pending
  #   cr_mode:       true or false, whether we are in Conditionally
  #                  Received mode for this sender; for not_in_cr_mode
  module Validation
    # name     a Symbol, below
    # action   what RFC 7868 has the receiver do, RULES' second column
    # reason   plain words, with the section
    Finding = Struct.new(:name, :action, :reason) do
      def to_s
        "#{name}: #{reason} (#{action})"
      end
    end

    # Every finding, its action under :rfc and :lenient, and its section.
    # The actions:
    #   :discard          the packet is dropped, nothing in it is used
    #   :ignore           the same, for a packet of another AS (6.5:
    #                     "the packet is ignored")
    #   :drop             the same, and the sender sends it again (5.2)
    #   :discard_and_ack  dropped, and acknowledged again (5.2)
    #   :no_adjacency     the HELLO forms no neighbor (5.3.2)
    #   :record           taken, and the finding logged and counted
    RULES = {
      truncated: [:discard, 'RFC 7868 6.5'],
      bad_checksum: [:discard, 'RFC 7868 6.5'],
      bad_version: [:discard, 'RFC 7868 6.5'],
      unknown_vrid: [:discard, 'RFC 7868 6.5'],
      as_mismatch: [:ignore, 'RFC 7868 6.5'],
      bad_tlv_length: [:discard, 'RFC 7868 6.6'],
      auth_mismatch: [:discard, 'RFC 7868 6.7.2'],
      source_not_link_local: [:discard, 'RFC 7868 6.1'],
      k_value_mismatch: [:no_adjacency, 'RFC 7868 5.3.2'],
      ack_on_multicast: [:record, 'RFC 7868 5.2'],
      duplicate: [:discard_and_ack, 'RFC 7868 5.2'],
      sequence_reused: [:record, 'RFC 7868 5.2, 6.5'],
      out_of_order: [:drop, 'RFC 7868 5.2'],
      update_from_pending: [:record, 'RFC 7868 5.3.4, 5.3.5'],
      not_in_cr_mode: [:drop, 'RFC 7868 5.2, 6.5']
    }.freeze

    # Where a rule leaves the receiver a choice, the stronger action
    # :strict takes (amendment 2). 5.2 says multicast packets "must
    # contain acknowledgment number of 0" and fixes no receiver action;
    # 6.5 makes a sequence number "unique with respect to a sending
    # router" and fixes none for one used again, which :strict discards
    # as it would a duplicate. Every other row's action is the RFC's, and
    # :strict applies it as :rfc does.
    STRICT = { ack_on_multicast: :discard, sequence_reused: :discard_and_ack }.freeze

    # The receive policies, amendment 2:
    #   :rfc      each finding's action
    #   :lenient  the same effect on state as :rfc; the daemon logs and
    #             captures every finding
    #   :strict   escalates only the findings in STRICT
    POLICIES = %i[rfc lenient strict].freeze

    # The verdict for a set of findings: the first of these any finding
    # asks for, else :accept.
    PRECEDENCE = %i[discard ignore drop discard_and_ack no_adjacency].freeze

    # The TLVs whose layout RFC 7868 gives (6.7.1, 6.7.3 to 6.7.5, 6.8):
    # one whose Length does not fit it is malformed (6.6). The layouts of
    # the authentication TLV, the TID list and the multiprotocol TLVs are
    # the ones peers and Wireshark use, not the RFC's figures, so a
    # misfit there is not called malformed by the RFC.
    RFC_LAYOUTS = %i[parameter sequence software_version multicast_sequence
                     ipv4_internal ipv4_external ipv4_community
                     ipv6_internal ipv6_external ipv6_community].freeze

    module_function

    # The findings for a packet: a Packet, or the octets that came.
    def check(packet, as: nil, vrids: [0], k: nil, auth: nil, multicast: nil, source: nil,
              last_sequence: nil, last_packet: nil, neighbor: nil, cr_mode: nil)
      octets = packet.is_a?(String) ? packet : packet.encode
      return [finding(:truncated, "#{octets.bytesize} octets, under the #{Packet::SIZE}-octet header")] if octets.bytesize < Packet::SIZE

      pk = Packet.new(octets)
      out = []
      add = ->(name, why) { out << finding(name, why) }

      add.(:bad_checksum, format('checksum 0x%04x, not 0x%04x', pk.checksum, pk.computed_checksum)) unless pk.checksum_ok?
      add.(:bad_version, "version #{pk.version}, not #{Packet::VERSION}") if pk.version != Packet::VERSION
      add.(:unknown_vrid, format('virtual router ID 0x%04x, not one we serve', pk.vrid)) unless vrids.include?(pk.vrid)
      add.(:as_mismatch, "AS #{pk.as}, not #{as}") if as && pk.as != as
      check_tlvs(pk, add)
      check_auth(pk, auth, add, octets, source) unless auth.nil?
      if source && pk.opcode == :hello && IPAddr.new(source).ipv6? && !IPAddr.new('fe80::/10').include?(source)
        add.(:source_not_link_local, "an IPv6 HELLO from #{source}, not a link-local address")
      end
      check_k(pk, k, add) if k
      add.(:ack_on_multicast, "acknowledgment #{pk.ack} in a multicast packet") if multicast && pk.ack != 0
      check_sequence(pk, last_sequence, last_packet, add) if last_sequence && pk.sequence != 0
      if neighbor == :pending && pk.opcode == :update && !pk.init?
        add.(:update_from_pending, 'an UPDATE from a neighbor still pending')
      end
      # 5.2: "Packets received by Router B with the CR-Flag MUST be
      # discarded and not acknowledged" when it is not in CR-Mode.
      add.(:not_in_cr_mode, 'the CR-Flag, and we are not in CR-Mode') if cr_mode == false && pk.cr?
      out
    end

    # The verdict for a received packet under a policy: one of
    # PRECEDENCE's actions, or :accept. The keywords are check's.
    def decide(packet, policy: :rfc, **context)
      raise ArgumentError, "unknown receive policy #{policy.inspect}, one of #{POLICIES.join(', ')}" unless POLICIES.include?(policy)

      verdict(check(packet, **context), policy)
    end

    # The verdict for findings already made, under a policy.
    def verdict(findings, policy = :rfc)
      raise ArgumentError, "unknown receive policy #{policy.inspect}, one of #{POLICIES.join(', ')}" unless POLICIES.include?(policy)

      actions = findings.map { |f| policy == :strict ? STRICT.fetch(f.name, f.action) : f.action }
      PRECEDENCE.find { actions.include?(_1) } || :accept
    end

    def finding(name, why)
      action, section = RULES.fetch(name)
      Finding.new(name, action, "#{why} (#{section})")
    end

    # 6.6: "A TLV is malformed if the TLV Length is invalid or if the TLV
    # extends beyond the end of the containing message." The packet keeps
    # such octets as its trailer; a TLV whose Length does not fit its
    # type's layout is kept as TLV::Unknown, reason :layout.
    def check_tlvs(pk, add)
      unless pk.trailer.empty?
        add.(:bad_tlv_length, "#{pk.trailer.bytesize} octets after the last whole TLV")
      end
      pk.tlvs.each do |t|
        next unless t.is_a?(TLV::Unknown) && t.reason == :layout && RFC_LAYOUTS.include?(t.name)

        add.(:bad_tlv_length, "#{t.name} with Length #{t.length}, which its layout does not fit")
      end
    end

    # 6.7.2: "Routers receiving a mismatch in authentication shall
    # discard the packet." With an Auth, the digest too (eigrp/auth.rb).
    def check_auth(pk, auth, add, octets, source)
      tlv = pk.tlv(:authentication)
      if auth == false
        add.(:auth_mismatch, 'an authentication TLV, and none is in use') if tlv
      elsif auth.is_a?(Auth)
        why = auth.check(octets, source: source)
        add.(:auth_mismatch, why) if why
      elsif tlv.nil?
        add.(:auth_mismatch, "no authentication TLV, and #{auth[:type]} is in use")
      elsif tlv.auth_type != auth[:type]
        add.(:auth_mismatch, "authentication type #{tlv.auth_type}, not #{auth[:type]}")
      end
    end

    # 5.3.2: "Two routers become neighbors only if their K-values are the
    # same." A HELLO with K1 to K5 at 255 is a goodbye (6.7.7), not a
    # mismatch.
    def check_k(pk, k, add)
      return unless pk.opcode == :hello

      p = pk.tlv(:parameter)
      return unless p.is_a?(TLV::Parameter) && !p.goodbye? && p.k != k

      add.(:k_value_mismatch, "K-values #{p.k.join(' ')}, not #{k.join(' ')}")
    end

    # 5.2: a receiver "will drop packets that are received out of order",
    # and "Duplicate packets are also discarded upon receipt", and
    # acknowledged. 6.5 makes the sequence number "unique with respect to
    # a sending router": one counter for all its neighbors, so a neighbor
    # sees gaps (FRR's do, test/fixtures/frr-plain.pcap). The one already
    # taken is a duplicate when it is the same packet again, a
    # retransmission; a different packet under it is a number used again,
    # which FRR's eigrpd does (docs/interop.md), taken and recorded. One
    # older than it, in sequence space, is out of order; any newer one is
    # in order. An UPDATE with the INIT-Flag starts the count again
    # (5.3.3: the neighbor may have gone down and come back up), so it is
    # only ever a duplicate.
    def check_sequence(pk, last, last_packet, add)
      if pk.sequence == last && last_packet && !same_packet?(pk, last_packet)
        add.(:sequence_reused, "sequence #{pk.sequence}, already taken for another #{last_packet.opcode} packet")
      elsif pk.sequence == last
        add.(:duplicate, "sequence #{pk.sequence}, already taken")
      elsif !newer?(pk.sequence, last) && !pk.init?
        add.(:out_of_order, "sequence #{pk.sequence}, older than the last taken, #{last}")
      end
    end

    # A retransmission is the same packet: its opcode, its flags but the
    # CR-Flag (a multicast packet comes again by unicast, Figure 8), and
    # its TLVs. The acknowledgment and the checksum may differ.
    def same_packet?(a, b)
      a.opcode == b.opcode && (a.flags - [:cr]) == (b.flags - [:cr]) &&
        a.tlvs.map(&:encode) == b.tlvs.map(&:encode) && a.trailer == b.trailer
    end

    # Whether sequence +a+ comes after +b+: less than half the 32-bit space
    # ahead, so the count may wrap (5.2: to one, never zero).
    def newer?(a, b)
      ((a - b) % 0x1_0000_0000).between?(1, 0x7fff_ffff)
    end
  end
end
