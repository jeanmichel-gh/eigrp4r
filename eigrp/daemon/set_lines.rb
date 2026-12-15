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

require 'yaml'

module EIGRP
  module Daemon
    # eigrp4rd's file as set lines, and back: bgp4rd's grammar
    # (bgp4r bgp/daemon/config.rb), on a file with no lists of mappings.
    #
    #   set as 100
    #   set k 1
    #   set k 0              # a plain list: one line per element, in order
    #   set interfaces e0 address 10.0.12.1/24
    #   delete interfaces e1
    #
    # - `set PATH... VALUE` and `delete PATH...`, whitespace separated; a
    #   value with whitespace, or empty, is quoted. A `#` comment and a
    #   blank line are ignored.
    # - `{}` is a mapping there with nothing in it, `[]` an empty list.
    # - A value's type is read from its token: true and false, an
    #   Integer, a Float, else a String.
    # - The first `set` to a path in one call replaces what was there,
    #   and the rest collect: so a list is its lines, and a scalar
    #   loaded on top of a file is changed.
    # - compare works on the lines, not the trees, so a file read back
    #   from its own lines shows no change.
    module SetLines
      class Error < StandardError; end

      EMPTY = '{}'
      EMPTY_LIST = '[]'

      module_function

      def to_set(tree)
        raise Error, 'a configuration is a mapping' unless tree.is_a?(Hash)

        lines = []
        render([], tree, lines)
        lines
      end

      def to_yaml(tree) = YAML.dump(stringify(tree))

      # What a secret's value is shown as to a client that may not change
      # the configuration.
      REDACTED = '<redacted>'

      # Whether a path's value is a secret: an interface's authentication
      # key.
      def secret?(path)
        path.size == 4 && path[0] == 'interfaces' && path[2] == 'authentication' && path[3] == 'key'
      end

      # +tree+ with every secret's value REDACTED; +tree+ is not touched.
      def redact(tree)
        tree = deep_copy(tree)
        interfaces = tree['interfaces']
        return tree unless interfaces.is_a?(Hash)

        interfaces.each_value do |i|
          auth = i.is_a?(Hash) && i['authentication']
          auth['key'] = REDACTED if auth.is_a?(Hash) && auth.key?('key')
        end
        tree
      end

      # Set lines with every secret's value REDACTED: a line that sets one
      # still says it is set, or changed.
      def redact_lines(lines)
        lines.map do |line|
          tokens = split(line, 0)
          next line unless tokens.first == 'set' && tokens.size >= 3

          path = tokens[1..-2]
          next line unless secret?(path.map { _1.is_a?(Array) ? _1[1] : _1 })

          (['set'] + path.map { _1.is_a?(Array) ? token(_1[1]) : _1 } + [REDACTED]).join(' ')
        end
      end

      def from_set(lines) = apply({}, lines)

      # +lines+ on top of +tree+; +tree+ is not touched.
      def apply(tree, lines)
        tree = deep_copy(tree)
        seen = {}
        Array(lines).each_with_index do |raw, i|
          line = raw.to_s.sub(/#.*\z/, '').strip
          next if line.empty?

          tokens = split(line, i)
          case tokens.shift
          when 'set'
            raise Error, "line #{i + 1}: set needs a path and a value: #{line.inspect}" if tokens.size < 2

            value = tokens.pop
            set(tree, tokens, scalar(value), i, seen)
          when 'delete'
            raise Error, "line #{i + 1}: delete needs a path: #{line.inspect}" if tokens.empty?

            unset(tree, tokens)
          else
            raise Error, "line #{i + 1}: #{line.split.first.inspect} is not set or delete: #{line.inspect}"
          end
        end
        tree
      end

      # What turns +running+ into +candidate+, as lines config.load takes
      # back: one set for a scalar changed, a delete and the new values
      # for a list changed, one delete for a subtree gone whole.
      def compare(running, candidate)
        before = group(to_set(running))
        after = group(to_set(candidate))
        lines = []
        roots = []
        (before.keys | after.keys).each do |path|
          old = before[path] || []
          new = after[path] || []
          next if old == new

          if new.empty?
            root = gone_root(path, after)
            next if roots.include?(root)

            roots << root
            lines << (['delete'] + root).join(' ')
          elsif old.size == 1 && new.size == 1
            lines << (['set'] + path + new).join(' ')
          else
            lines << (['delete'] + path).join(' ') unless old.empty?
            new.each { lines << (['set'] + path + [_1]).join(' ') }
          end
        end
        lines
      end

      def deep_copy(value)
        case value
        when Hash then value.to_h { |k, v| [k.to_s, deep_copy(v)] }
        when Array then value.map { deep_copy(_1) }
        when String then value.dup
        else value
        end
      end

      def stringify(value) = deep_copy(value)

      # ---- rendering ----

      def render(path, value, lines)
        case value
        when Hash
          if value.empty?
            lines << (['set'] + path + [EMPTY]).join(' ') unless path.empty?
          else
            value.each { |k, v| render(path + [token(k)], v, lines) }
          end
        when Array
          lines << (['set'] + path + [EMPTY_LIST]).join(' ') if value.empty?
          value.each do |v|
            raise Error, "#{path.join(' ')} is a list of values, so it cannot hold a #{v.class}" if v.is_a?(Hash) || v.is_a?(Array)

            render(path, v, lines)
          end
        when nil then nil
        else lines << (['set'] + path + [token(value)]).join(' ')
        end
      end

      # A value as one token, quoted when it would not read back as itself.
      def token(value)
        s = value.to_s
        return s.inspect if s.empty? || s.match?(/[\s"#]/) || (value.is_a?(String) && scalar(s) != s)

        s
      end

      # ---- reading ----

      def split(line, index)
        tokens = []
        rest = line
        until rest.empty?
          if rest.start_with?('"')
            m = rest.match(/\A"((?:[^"\\]|\\.)*)"(\s+|\z)/) or raise Error, "line #{index + 1}: a quote is not closed: #{line.inspect}"
            tokens << [:quoted, m[1].gsub(/\\(.)/, '\1')]
          else
            m = rest.match(/\A(\S+)(\s+|\z)/)
            tokens << m[1]
          end
          rest = m.post_match
        end
        tokens
      end

      def scalar(t)
        return t[1] if t.is_a?(Array) # quoted: a String as written

        case t
        when EMPTY then {}
        when EMPTY_LIST then []
        when 'true' then true
        when 'false' then false
        when /\A-?\d+\z/ then Integer(t, 10)
        when /\A-?\d+\.\d+\z/ then Float(t)
        else t
        end
      end

      def name(t) = t.is_a?(Array) ? t[1] : t

      def set(tree, path, value, index, seen)
        *inner, leaf = path.map { name(_1) }
        at = tree
        inner.each do |k|
          at = (at[k] ||= {})
          raise Error, "line #{index + 1}: #{k} holds a value, not a mapping" unless at.is_a?(Hash)
        end
        key = path.map { name(_1) }
        if seen.key?(key)
          at[leaf] = [at[leaf]] unless at[leaf].is_a?(Array) && seen[key] == :list
          at[leaf] << value
          seen[key] = :list
        else
          at[leaf] = value
          seen[key] = :one
        end
      end

      def unset(tree, path)
        *inner, leaf = path.map { name(_1) }
        at = inner.reduce(tree) { |h, k| h.is_a?(Hash) ? h[k] : nil }
        at.delete(leaf) if at.is_a?(Hash)
      end

      # ---- comparing ----

      # { path tokens => [value tokens] }, in the order of the lines.
      def group(lines)
        lines.each_with_object({}) do |line, out|
          tokens = split(line, 0).map { _1.is_a?(Array) ? _1[1].inspect : _1 }
          tokens.shift
          (out[tokens[0..-2]] ||= []) << tokens.last
        end
      end

      def gone_root(path, after)
        (1..path.size).each do |n|
          prefix = path[0, n]
          return prefix if after.keys.none? { _1[0, n] == prefix }
        end
        path
      end
    end
  end
end
