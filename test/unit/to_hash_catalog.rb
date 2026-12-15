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

# One to_hash per codec class, as bgp4r's and bfd4r's
# test/unit/to_hash_catalog.rb: each must build its object and come back
# the same, from the hash and from the wire. to_hash_catalog_test.rb
# checks that every codec class has an entry.
module ToHashCatalog
  DIGEST = ['80a7f05ac0f1cd3d8c0ebef494524da0'].pack('H*')

  ENTRIES = [
    [EIGRP::Packet, { opcode: :hello, as: 100, tlvs: [{ type: :parameter, k: [1, 0, 1, 0, 0, 0], hold_time: 15 },
                                                       { type: :software_version, vendor_major: 10, vendor_minor: 7,
                                                         eigrp_major: 1, eigrp_minor: 2 }] }],
    [EIGRP::Packet, { version: 9, opcode: 99, flags: 0x10, sequence: 3, ack: 2, vrid: 0x8000, as: 0,
                      checksum: 0xdead, trailer: "\x00\x01".b }],
    [EIGRP::Packet, { opcode: :update, flags: %i[init eot], sequence: 1, ack: 1, as: 100 }],
    [EIGRP::TLV::Unknown, { type: 0x0999, value: "\xab".b }],
    [EIGRP::TLV::Unknown, { type: :peer_termination, value: "\x0a\x00\x00\x01".b, length: 99 }],
    [EIGRP::TLV::Parameter, { type: :parameter, k: [255, 255, 255, 255, 255, 255], hold_time: 15 }],
    [EIGRP::TLV::Parameter, { type: :parameter, k: [1, 0, 1, 0, 0, 0], hold_time: 9, trailer: "\xab\xcd".b }],
    [EIGRP::TLV::Ipv4Internal, { type: :ipv4_internal, delay: 2560, bandwidth: 25_600, prefix: '10.1.0.0/16',
                                 trailer: "\x00\x00".b }],
    [EIGRP::TLV::Authentication, { type: :authentication, auth_type: :md5, key_id: 1, digest: DIGEST }],
    [EIGRP::TLV::Authentication, { type: :authentication, auth_type: 9, auth_length: 99, key_sequence: 7,
                                   pad: 'padding!'.b, digest: ''.b }],
    [EIGRP::TLV::Sequence, { type: :sequence, addresses: ['10.88.0.12', 'fe80::1', { octets: "\x01\x02".b }] }],
    [EIGRP::TLV::SoftwareVersion, { type: :software_version, vendor_major: 0, vendor_minor: 1, eigrp_major: 2, eigrp_minor: 0 }],
    [EIGRP::TLV::MulticastSequence, { type: :multicast_sequence, sequence: 42 }],
    [EIGRP::TLV::TidList, { type: :tid_list, tids: [0, 2], flags: 1, tid_length: 3 }],
    [EIGRP::TLV::Ipv4Internal, { type: :ipv4_internal, delay: 2560, bandwidth: 25_600, mtu: 1, prefix: '192.0.2.1/32' }],
    [EIGRP::TLV::Ipv4Internal, { type: :ipv4_internal, next_hop: '10.0.0.2', delay: 0xffff_ffff, bandwidth: 0,
                                 hop_count: 3, reliability: 1, load: 255, internal_tag: 9, flags: [:active],
                                 prefix: ['10.0.0.0/8', '0.0.0.0/0'], length: 200 }],
    [EIGRP::TLV::Ipv4External, { type: :ipv4_external, origin_router: '10.0.0.3', external_as: 65_001, admin_tag: 7,
                                 external_metric: 20, external_protocol: :bgp, external_flags: [:candidate_default],
                                 delay: 2560, bandwidth: 256, prefix: '203.0.113.0/24' }],
    [EIGRP::TLV::Ipv6Internal, { type: :ipv6_internal, delay: 2560, bandwidth: 25_600, prefix: '2001:db8:1::/64' }],
    [EIGRP::TLV::Ipv6External, { type: :ipv6_external, next_hop: 'fe80::1', origin_router: '10.0.0.3',
                                 external_reserved: 1, external_protocol: 12, delay: 1, bandwidth: 2,
                                 flags: 0x80, prefix: '2001:db8::/32' }],
    [EIGRP::TLV::Ipv4Community, { type: :ipv4_community, destination: '192.0.2.0',
                                  communities: [{ type: 0x8800, value: 0x64 }] }],
    [EIGRP::TLV::Ipv6Community, { type: :ipv6_community, destination: '2001:db8::', reserved: 1,
                                  community_length: 9, communities: [] }],
    [EIGRP::TLV::MpInternal, { type: :mp_internal, afi: :ipv4, router_id: '10.0.0.1', priority: 1, hop_count: 1,
                               delay: 10_000_000, bandwidth: 100_000, opaque_flags: %i[active replicated],
                               next_hop: '10.0.0.2', extended: "\x02\x02\x00\x00\x00\x07".b, prefix: '192.0.2.0/24' }],
    [EIGRP::TLV::MpExternal, { type: :mp_external, afi: :ipv6, tid: 3, router_id: '10.0.0.3', delay: 0xffff_ffff_ffff,
                               bandwidth: 0xffff_ffff_ffff, origin_router: '10.0.0.3', external_as: 1, external_metric: 2,
                               external_protocol: :ospf, prefix: '2001:db8::/48' }]
  ].freeze
end
