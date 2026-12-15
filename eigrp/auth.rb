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

require 'digest'
require 'openssl'
require 'eigrp/packet'

module EIGRP
  # One interface's authentication: its mode and key, signing what we
  # send and checking what we receive (RFC 7868 6.7.2).
  #
  # 6.7.2 says what the AUTHENTICATION_TYPE TLV carries and that a
  # mismatch is discarded, not what a digest covers. The formulas here
  # are FRR's eigrpd's (eigrp_packet.c, eigrp_make_md5_digest and
  # eigrp_make_sha256_digest, in 10.5.1 and 10.7.1 alike), the only ones
  # seen on a wire: every packet FRR 10.5.1 signed with MD5, and 10.7.1
  # in either mode, checks here with its key and fails with another, but
  # an MD5 INIT, whose digest has no key (test/fixtures/frr-md5*.pcap,
  # frr-hmac-sha-256.pcap; docs/authentication.md). The TLV is the
  # packet's first, at octet 20, as FRR reads it, and every field before
  # the digest is in the octets hashed, with the checksum and the digest
  # zero:
  #
  # - MD5, a HELLO (an acknowledgment too): MD5 of octets 0 to 43, then
  #   the key, padded with zeros to 16 octets. The HELLO's other TLVs,
  #   its K-values among them, are not covered.
  # - MD5, an UPDATE with the INIT-Flag: MD5 of octets 0 to 39, with no
  #   key at all.
  # - MD5, every other packet: as a HELLO, then octets 60 up to 20 before
  #   the end. The last 20 octets are not covered; we do not know why.
  # - HMAC-SHA-256: HMAC-SHA-256 of the whole packet, keyed with a line
  #   feed, the key and the sender's address in dotted decimal.
  #
  # FRR signs every packet with MD5, and only its HELLOs with
  # HMAC-SHA-256. We sign every packet in both modes, and discard any
  # packet whose digest does not check, or that carries none, as 6.7.2
  # asks: under HMAC-SHA-256 FRR's other packets are discarded (the
  # owner's decision, 2026-12-14).
  class Auth
    MODES = { 'md5' => :md5, 'hmac-sha-256' => :hmac_sha_256 }.freeze
    DIGEST = { md5: 16, hmac_sha_256: 32 }.freeze
    AT = 44 # where the digest starts: the header and the TLV's 24 fixed octets

    attr_reader :type, :key_id

    # type    :md5 or :hmac_sha_256
    # key     the shared secret
    # key_id  the TLV's Key ID; FRR sends its key chain's index with MD5
    #         and 0 with HMAC-SHA-256
    def initialize(type:, key:, key_id: nil)
      raise ArgumentError, "unknown authentication type #{type.inspect}" unless DIGEST.key?(type)
      raise ArgumentError, 'the key is a non-empty String' unless key.is_a?(String) && !key.empty?

      @type = type
      @key = key.b.freeze
      @key_id = key_id || (type == :md5 ? 1 : 0)
    end

    def mode = MODES.key(@type)

    def ==(other) = other.is_a?(Auth) && [type, key_id, key] == [other.type, other.key_id, other.key]

    def inspect = "#<EIGRP::Auth #{mode} key #{@key_id}>"
    alias to_s inspect

    # +packet+, a Packet, signed as sent from +source+: its own
    # authentication TLV first, the digest, then the checksum.
    def sign(packet, source:)
      h = packet.to_hash
      h.delete(:checksum)
      tlvs = Array(h[:tlvs]).reject { _1[:type] == :authentication }
      h[:tlvs] = [{ type: :authentication, auth_type: @type, key_id: @key_id, digest: "\0".b * DIGEST[@type] }] + tlvs
      octets = Packet.new(h).encode.b
      octets[2, 2] = "\0\0"
      octets[AT, DIGEST[@type]] = digest(octets, source)
      octets[2, 2] = [Codec.checksum(octets)].pack('n')
      Packet.new(octets)
    end

    # Why +octets+ from +source+ fail our authentication, or nil.
    def check(octets, source:)
      octets = octets.b
      tlv = Packet.new(octets).tlvs.first
      return 'no authentication TLV first, at octet 20' unless tlv.is_a?(TLV::Authentication)
      return "authentication type #{tlv.auth_type}, not #{@type}" unless tlv.auth_type == @type

      size = DIGEST[@type]
      return "a digest of #{tlv.digest.bytesize} octets, not #{size}" unless tlv.digest.bytesize == size && tlv.auth_length == size

      zeroed = octets.dup
      zeroed[2, 2] = "\0\0"
      zeroed[AT, size] = "\0" * size
      digest(zeroed, source) == tlv.digest ? nil : "the #{mode} digest does not check with our key"
    end

    attr_reader :key
    protected :key

    private

    # The digest of +z+, a packet with its checksum and digest zero.
    def digest(z, source)
      return OpenSSL::HMAC.digest('SHA256', "\n".b + @key + source.to_s.b, z) if @type == :hmac_sha_256

      keyed = z.byteslice(0, AT) + @key + ("\0".b * [16 - @key.bytesize, 0].max)
      data = case kind(z)
             when :hello then keyed
             when :init then z.byteslice(0, 40)
             else keyed + z.byteslice(60, [z.bytesize - 20 - 60, 0].max).to_s
             end
      Digest::MD5.digest(data)
    end

    def kind(z)
      return :hello if z.getbyte(1) == Packet::OPCODES[:hello]

      z.getbyte(1) == Packet::OPCODES[:update] && z.byteslice(4, 4).unpack1('N') & Packet::FLAGS[:init] != 0 ? :init : :other
    end
  end
end
