#--
# Copyright 2026 Jean-Michel Esnault.
# All rights reserved.
# See LICENSE.txt for permissions.
#
# This file is part of EIGRP4R.
# SPDX-License-Identifier: BSD-2-Clause
#++

module EIGRP
  # A packet capture's fields, in the shape routescope's packet pane reads
  # and bfd4r's, ospfv2's and isis's dissectors print:
  #
  #   { name:, offset:, length:, value:, show:, mask:, children: }
  #
  # offset and length are in octets from the start of the frame. mask is
  # a field's bits within its octets, big endian, for a field that is not
  # whole octets. value is what the wire holds: an Integer, or the octets
  # as hex. show is the text for a person. Keys with no value are left out.
  #
  # Packet#to_capture and each TLV's build theirs with these;
  # eigrp/capture/frame.rb, the layers below EIGRP, too.
  module Capture
    module_function

    def field(name, offset, length, value = nil, show = nil, mask: nil, children: nil)
      h = { name: name, offset: offset, length: length }
      h[:value] = value unless value.nil?
      h[:show] = show unless show.nil?
      h[:mask] = mask if mask
      h[:children] = children if children && !children.empty?
      h
    end

    def hex(octets)
      octets.unpack1('H*')
    end
  end
end
