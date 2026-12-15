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
require 'stringio'
require 'tmpdir'
require 'eigrp4r'
require 'eigrp/capture'
require_relative '../support/capture_check'

# eigrp4r capture: frames dissected down to EIGRP, and the JSON lines
# routescope's packet pane reads (docs/capture.md). FRR's eigrpd's
# captures are read whole; the other cases are frames built here.
class Capture_Test < Test::Unit::TestCase
  include CaptureCheck
  include EIGRP

  FIXTURES = File.expand_path('../fixtures', __dir__)
  HELLO = Packet.new(opcode: :hello, as: 100, tlvs: [{ type: :parameter, k: [1, 0, 1, 0, 0, 0], hold_time: 15 }]).encode

  # ---- frames built here

  def checksum(octets)
    sum = octets.unpack('n*').sum
    sum = (sum & 0xffff) + (sum >> 16) while sum > 0xffff
    ~sum & 0xffff
  end

  def ipv4(payload, src: '10.0.12.1', dst: '224.0.0.10', proto: 88, bad_sum: false)
    head = [0x45, 0xc0, 20 + payload.bytesize, 1, 0, 1, proto, 0].pack('CCnnnCCn') +
           IPAddr.new(src).hton + IPAddr.new(dst).hton
    sum = checksum(head) ^ (bad_sum ? 1 : 0)
    head[10, 2] = [sum].pack('n')
    head + payload
  end

  def ipv6(payload, src: 'fe80::1', dst: 'ff02::a')
    [0x6000_0000, payload.bytesize, 88, 1].pack('NnCC') + IPAddr.new(src).hton + IPAddr.new(dst).hton + payload
  end

  def ethernet(ip, vlans: [], type: 0x0800)
    ("\x01\x00\x5e\x00\x00\x0a\x02\x00\x00\x00\x00\x01".b + vlans.map { [0x8100, _1].pack('nn') }.join.b +
     [type].pack('n') + ip).b
  end

  def sll(ip, type: 0x0800)
    ([4, 1, 6].pack('nnn') + "\x02\x00\x00\x00\x00\x01\x00\x00".b + [type].pack('n') + ip).b
  end

  def dissect(octets, link: :ethernet)
    fr = Capture::Frame.new(octets, link: link)
    h = fr.to_h
    assert_capture_reads(octets, { name: 'frame', offset: 0, length: octets.bytesize, children: h[:fields] })
    [fr, h]
  end

  def names(h) = h[:fields].map { _1[:name] }

  # ---- FRR's captures, every frame whole

  def test_frrs_captures
    { 'frr-plain.pcap' => 133, 'frr-md5.pcap' => 17, 'frr-hmac-sha-256.pcap' => 16 }.each do |file, count|
      reader = Capture::Pcap.new(File.open(File.join(FIXTURES, file), 'rb'))
      n = 0
      reader.each do |rec|
        fr, h = dissect(rec.data)
        assert fr.eigrp?, file
        ip = h[:fields][1]
        eigrp = Packet.new(rec.data.byteslice(14 + 20, ip[:children][3][:value] - 20))
        assert_equal eigrp.to_s, h[:summary], file
        assert_equal %w[Ethernet IPv4 EIGRP], names(h).first(3), file
        n += 1
      end
      assert_equal count, n, file
    end
  end

  # docs/interop.md: FRR sent one multicast UPDATE with an acknowledgment.
  def test_frrs_multicast_ack_is_shown
    out = StringIO.new
    assert_equal 0, Capture.run(['-r', File.join(FIXTURES, 'frr-plain.pcap')], out: out)
    errors = out.string.lines.map { JSON.parse(_1) }.filter_map { _1.dig('packet', 'errors') }.flatten
    assert_equal ['ack_on_multicast: acknowledgment 2 in a multicast packet (RFC 7868 5.2) (record)'], errors
  end

  def test_an_authenticated_hello
    reader = Capture::Pcap.new(File.open(File.join(FIXTURES, 'frr-md5.pcap'), 'rb'))
    _, h = dissect(reader.next.data)
    auth = h[:fields][2][:children].find { _1[:name] == 'Authentication TLV' }
    assert_equal '2 md5', auth[:children].find { _1[:name] == 'auth type' }[:show]
  end

  # ---- frames built here

  def test_tagged_frames
    [[10], [100, 10]].each do |vlans|
      fr, h = dissect(ethernet(ipv4(HELLO), vlans: vlans, type: 0x0800).then { |e| e })
      assert fr.eigrp?
      tags = h[:fields][0][:children].select { _1[:name] == 'VLAN tag' }.map { _1[:show] }
      assert_equal vlans.map { "VLAN #{_1}" }, tags
    end
  end

  def test_linux_cooked
    fr, h = dissect(sll(ipv4(HELLO)), link: :sll)
    assert fr.eigrp?
    assert_equal ['Linux cooked capture', 'IPv4', 'EIGRP'], names(h)
  end

  def test_ipv6
    fr, h = dissect(ethernet(ipv6(HELLO), type: 0x86dd))
    assert fr.eigrp?
    assert_equal %w[Ethernet IPv6 EIGRP], names(h)
    assert_empty h[:errors]
    _, h = dissect(ethernet(ipv6(HELLO, src: '2001:db8::1'), type: 0x86dd))
    assert_equal Validation.check(HELLO, source: '2001:db8::1').map(&:to_s), h[:errors]
    assert_match(/\Asource_not_link_local: /, h[:errors].first)
  end

  def test_what_eigrp4rd_would_drop_is_said
    bad = HELLO.dup
    bad.setbyte(2, bad.getbyte(2) ^ 1)
    _, h = dissect(ethernet(ipv4(bad)))
    assert_match(/\Abad_checksum: checksum 0x\h{4}, not 0x\h{4}/, h[:errors].first)
    _, h = dissect(ethernet(ipv4(HELLO, bad_sum: true)))
    assert_include h[:errors], 'IPv4 header checksum is wrong'
  end

  def test_short_and_foreign_packets
    fr, h = dissect(ethernet(ipv4(HELLO.byteslice(0, 10))))
    assert fr.eigrp?
    assert_equal %w[Ethernet IPv4 truncated], names(h)
    assert_match(/\Atruncated: 10 octets, under the 20-octet header/, h[:errors].first)
    fr, h = dissect(ethernet(ipv4("\x00\x01\x00\x02\x00\x0c\x00\x00abcd".b, proto: 17)))
    refute fr.eigrp?
    assert_equal ['not EIGRP', %w[Ethernet IPv4 payload]], [h[:summary], names(h)]
    fr, h = dissect(ethernet("\xaa\xbb".b, type: 0x0806))
    assert_equal ['ethertype 0x0806 is not IP'], h[:errors]
    _, h = dissect("\x01\x02".b)
    assert_equal ['data'], names(h)
  end

  # ---- the command

  def pcap(*frames, link: 1)
    [0xa1b2c3d4, 2, 4, 0, 0, 65_535, link].pack('VvvVVVV') +
      frames.map { |fr| [1_765_700_000, 5, fr.bytesize, fr.bytesize].pack('VVVV') + fr }.join.b
  end

  def run_capture(*argv, input: nil)
    out = StringIO.new
    status = Dir.mktmpdir do |dir|
      if input
        path = File.join(dir, 'in.pcap')
        File.binwrite(path, input)
        argv = argv.map { _1 == :file ? path : _1 }
      end
      Capture.run(argv, out: out)
    end
    [status, out.string.lines.map { JSON.parse(_1) }]
  end

  def test_the_lines
    status, lines = run_capture('capture', '-r', :file, '-c', '2', input: pcap(*[ethernet(ipv4(HELLO))] * 3))
    assert_equal 0, status
    assert_equal({ 'interface' => nil, 'link' => 'ethernet', 'unit' => 'frame', 'filter' => Capture::FILTER },
                 lines[0]['capture'].slice('interface', 'link', 'unit', 'filter'))
    assert_equal [1, 2], lines.drop(1).map { _1.dig('packet', 'seq') }, '-c 2'
    p = lines[1]['packet']
    assert_equal %w[errors fields hex length seq summary time], p.keys.sort
    assert_equal ['2025-12-14T08:13:20.000005Z', ethernet(ipv4(HELLO)).unpack1('H*')], p.values_at('time', 'hex')
  end

  # On any, the filter lets what is not IP through, and only EIGRP is
  # printed; with a filter of one's own, every frame.
  def test_on_any_only_eigrp
    input = pcap(ethernet("\xaa\xbb".b, type: 0x0806), ethernet(ipv4(HELLO)))
    _, lines = run_capture('-i', 'any', '-r', :file, input: input)
    assert_equal [[1, 'EIGRP v2']], lines.drop(1).map { [_1.dig('packet', 'seq'), _1.dig('packet', 'summary')[0, 8]] }
    _, lines = run_capture('-i', 'any', '-f', 'ip', '-r', :file, input: input)
    assert_equal 2, lines.size - 1
  end

  def test_errors_are_one_line
    status, lines = run_capture('-r', :file, input: 'not a pcap at all, really'.b)
    assert_equal [1, [{ 'error' => 'not a pcap stream (magic 0x20746f6e)' }]], [status, lines]
    status, lines = run_capture('-r', :file, input: pcap(link: 105))
    assert_equal [1, [{ 'error' => 'link type 105 is not supported' }]], [status, lines]
    status, lines = run_capture('-r', '/nonexistent.pcap')
    assert_equal [1, [{ 'error' => 'No such file or directory @ rb_sysopen - /nonexistent.pcap' }]], [status, lines],
                 'a missing file is not a missing tcpdump'
  end

  def test_the_filters_and_tcpdump
    assert_equal 'ip proto 88 or ip6 proto 88 or (vlan and (ip proto 88 or ip6 proto 88 or (vlan and (ip proto 88 or ip6 proto 88))))',
                 Capture.filter('eth0')
    assert_equal 'ip proto 88 or ip6 proto 88 or not (ip or ip6)', Capture.filter('any')
    assert_equal %w[tcpdump -U -n -s 0 -y LINUX_SLL -w - -i any ip proto 88],
                 Capture.tcpdump(interface: 'any', filter: 'ip proto 88')
  end

  def test_the_program
    exe = File.expand_path('../../exe/eigrp4r', __dir__)
    out = IO.popen([RbConfig.ruby, exe, 'capture', '-r', File.join(FIXTURES, 'frr-md5.pcap'), '-c', '1'], &:read)
    assert_equal %w[capture packet], out.lines.map { JSON.parse(_1).keys.first }
    err = IO.popen([RbConfig.ruby, exe, 'bogus', err: %i[child out]], &:read)
    assert_match(/unknown command "bogus"/, err)
    refute $?.success?
  end
end
