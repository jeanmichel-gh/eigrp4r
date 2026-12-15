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

require 'eigrp/packet'
require 'eigrp/validation'

module EIGRP
  # The catalog of crafted packets, as bgp4r's BGP::Fault, bfd4r's and
  # ldp4r's (routescope docs/design/protocol-conventions.md, part 3, and
  # docs/design/eigrp.md, "EIGRP::Fault and EIGRP::Behaviour"). The
  # injector sends each one to a receiver and checks what it did against
  # what RFC 7868 expects.
  #
  # Each entry is a packet from a peer to a receiver whose neighbor it
  # is, in the state the entry names. All but the one wrong thing is what
  # a correct peer sends, so each entry makes one Validation finding, the
  # one it is named for.
  #
  #   Fault.build(:bad_version, as: 100)    # => Packet, or octets
  #   Fault.wire(:bad_version, as: 100)     # => octets
  #   Fault.before(:duplicate, as: 100)     # => the Packets the peer sends first
  #   Fault.context(:duplicate, as: 100)    # => what Validation is told
  #
  # The peer's sequence numbers: its INIT UPDATE is 1, and an entry's
  # own packets go on from 2.
  module Fault
    # The route an entry's UPDATE carries, and another.
    ROUTE = '198.51.100.0/24'
    OTHER_ROUTE = '203.0.113.0/24'

    # Each entry: [name, description, what the RFC expects of the
    # receiver, the RFC 7868 section, a block (as) that builds the packet
    # or its octets], then options:
    #
    #   state:      the sender's neighbor state at the receiver, :up or
    #               :pending; :up when not given
    #   before:     a block (as) building the packets the peer sends
    #               first, in order
    #   multicast:  true when it comes to 224.0.0.10
    #   source:     its IP source, when not the peer's address
    #   context:    more of what Validation is told about the receiver,
    #               as Validation.check's keywords
    #
    # The name is the Validation finding, and expect its action under
    # the :rfc policy. :record is where RFC 7868 gives the receiver no
    # action: the packet is taken, and the fault matrix records what each
    # receiver does.
    CATALOG = [
      [:truncated, 'a packet of 12 octets, under the 20-octet header', :discard, '6.5',
       ->(as) { Fault.hello(as).encode.byteslice(0, 12) }],
      [:bad_checksum, 'a HELLO whose checksum is not the one its octets call for', :discard, '6.5',
       ->(as) { Fault.hello(as, checksum: Fault.hello(as).computed_checksum ^ 0xffff) }],
      [:bad_version, 'a HELLO of header version 3', :discard, '6.5',
       ->(as) { Fault.hello(as, version: 3) }],
      [:unknown_vrid, 'a HELLO for virtual router 0x8000, the Unicast Service Family', :discard, '6.5',
       ->(as) { Fault.hello(as, vrid: 0x8000) }],
      [:as_mismatch, 'a HELLO for another autonomous system', :ignore, '6.5',
       ->(as) { Fault.hello(as == 0xffff ? 1 : as + 1) }],
      [:bad_tlv_length, 'an UPDATE whose last TLV, of Length 40, ends after 4 of its octets', :discard, '6.6',
       ->(as) { Fault.update(as, sequence: 2, trailer: [0x0102, 40].pack('nn') + "\x00".b * 4) }],
      [:auth_mismatch, 'an UPDATE with an MD5 authentication TLV, to a receiver that uses none', :discard, '6.7.2',
       ->(as) { Fault.update(as, sequence: 2, auth: true) }, { context: { auth: false } }],
      [:source_not_link_local, 'a HELLO from 2001:db8::2, an IPv6 address that is not link-local', :discard, '6.1',
       ->(as) { Fault.hello(as) }, { source: '2001:db8::2' }],
      [:k_value_mismatch, 'a HELLO with K-values 1 1 1 0 0 0, not 1 0 1 0 0 0', :no_adjacency, '5.3.2',
       ->(as) { Fault.hello(as, k: [1, 1, 1, 0, 0, 0]) }],
      [:ack_on_multicast, 'a multicast UPDATE with acknowledgment 7', :record, '5.2',
       ->(as) { Fault.update(as, sequence: 2, ack: 7) }, { multicast: true }],
      [:duplicate, 'the same UPDATE again, under the number already taken', :discard_and_ack, '5.2',
       ->(as) { Fault.update(as, sequence: 2) }, { before: ->(as) { [Fault.update(as, sequence: 2)] } }],
      [:sequence_reused, 'an UPDATE for another route, under the number already taken', :record, '5.2, 6.5',
       ->(as) { Fault.update(as, sequence: 2, route: OTHER_ROUTE) }, { before: ->(as) { [Fault.update(as, sequence: 2)] } }],
      [:out_of_order, 'UPDATE 2 after UPDATE 3', :drop, '5.2',
       ->(as) { Fault.update(as, sequence: 2) }, { before: ->(as) { [Fault.update(as, sequence: 3, route: OTHER_ROUTE)] } }],
      [:update_from_pending, 'an UPDATE before the peer has sent its INIT', :record, '5.3.4, 5.3.5',
       ->(as) { Fault.update(as, sequence: 1) }, { state: :pending }],
      [:not_in_cr_mode, 'an UPDATE with the CR-Flag, to a receiver not in CR-Mode', :drop, '5.2, 6.5',
       ->(as) { Fault.update(as, sequence: 2, flags: [:cr]) }]
    ].freeze

    module_function

    def names
      CATALOG.map(&:first)
    end

    def entry(name)
      CATALOG.find { _1[0] == name } or
        raise ArgumentError, "unknown fault #{name.inspect}, one of #{names.join(', ')}"
    end

    def description(name) = entry(name)[1]
    def expect(name) = entry(name)[2]
    def rfc(name) = "RFC 7868 #{entry(name)[3]}"
    def options(name) = entry(name)[5] || {}
    def state(name) = options(name).fetch(:state, :up)
    def multicast?(name) = options(name).fetch(:multicast, false)
    def source(name) = options(name)[:source]

    # The packet, or for :truncated its octets.
    def build(name, as:)
      entry(name)[4].call(as)
    end

    def wire(name, as:)
      pk = build(name, as: as)
      pk.is_a?(Packet) ? pk.encode : pk
    end

    def before(name, as:)
      options(name)[:before]&.call(as) || []
    end

    # What Validation.check is told: the receiver's AS, K-values and
    # virtual router, and the sender's state there. Up, the last packet
    # taken from it is its INIT, 1, unless the entry sends others first.
    def context(name, as:, peer: nil)
      ctx = { as: as, vrids: [0], k: TLV::Parameter::DEFAULT_K, multicast: multicast?(name),
              source: source(name) || peer, cr_mode: false, neighbor: state(name) }
      if state(name) == :up
        last = before(name, as: as).last || init(as)
        ctx.merge!(last_sequence: last.sequence, last_packet: last)
      end
      ctx.merge(options(name).fetch(:context, {}))
    end

    # A correct peer's packets, with any header field changed: a HELLO with the default K-values and a hold time of 15 s.
    def hello(as, k: TLV::Parameter::DEFAULT_K, **header)
      Packet.new(opcode: :hello, as: as,
                 tlvs: [{ type: :parameter, k: k, hold_time: 15 }, { type: :software_version }], **header)
    end

    # The peer's INIT UPDATE, sequence 1, acknowledging the receiver's
    # +ack+ (Figure 9).
    def init(as, ack: 0)
      Packet.new(opcode: :update, as: as, flags: [:init], sequence: 1, ack: ack)
    end

    # An UPDATE of one internal route, 100 Mb/s and a delay of 100 us:
    # the peer's own, one hop away. With auth, an MD5 authentication
    # TLV first.
    def update(as, sequence:, route: ROUTE, auth: false, **header)
      tlvs = [{ type: :ipv4_internal, next_hop: '0.0.0.0', delay: 2560, bandwidth: 25_600, mtu: 1500,
                prefix: route }]
      tlvs.unshift({ type: :authentication, auth_type: :md5, key_id: 1, digest: "\x00".b * 16 }) if auth
      Packet.new(opcode: :update, as: as, sequence: sequence, tlvs: tlvs, **header)
    end
  end
end
