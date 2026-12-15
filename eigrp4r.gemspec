require File.expand_path('eigrp/version', __dir__)

Gem::Specification.new do |s|
  s.name = 'eigrp4r'
  s.version = EIGRP::VERSION
  s.authors = ['Jean-Michel Esnault']
  s.summary = 'EIGRP in Ruby: build, parse and check EIGRP packets'
  s.description = 'A pure Ruby library to build, parse and send EIGRP (RFC 7868), ' \
                  'valid or not, for routing labs and protocol tests.'
  s.homepage = 'https://github.com/jeanmichel-gh/eigrp4r'
  s.license = 'GPL-3.0-or-later'
  s.require_paths = ['.']
  s.bindir = 'exe'
  s.executables = %w[eigrp4r eigrp4rd eigrp4r-cli eigrp4r-sim]
  # 3.2, as bfd4r, isis, ospfv2 and bgp4r (routescope docs/design/eigrp.md).
  s.required_ruby_version = '>= 3.2'
  # A test must not load this file: git ls-files fails where there is
  # no .git, as in a Docker image (bgp4r CLAUDE.md).
  s.files = `git ls-files -z`.split("\x0")
end
