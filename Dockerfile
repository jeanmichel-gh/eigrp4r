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

# eigrp4r in a container: eigrp4rd, eigrp4r-cli and eigrp4r-sim, and
# Ruby for the one-line API clients routescope runs here.
#
#   docker build -t eigrp4r:latest .
#   docker run --rm --network container:NODE --cap-add NET_ADMIN --cap-add NET_RAW \
#     -v $PWD/eigrp4rd.yml:/etc/eigrp4r/eigrp4rd.yml eigrp4r
#   docker run --rm --entrypoint eigrp4r-sim --cap-add NET_RAW \
#     -v $PWD/sim.yml:/etc/eigrp4r/sim.yml eigrp4r -f /etc/eigrp4r/sim.yml
#
# eigrp4rd runs in the network namespace of the router it routes for
# (routescope docs/design/eigrp.md, "The labs"). It sends and receives
# on raw IP sockets, protocol 88, and writes its routes through netlink,
# so it needs CAP_NET_RAW and CAP_NET_ADMIN, granted at run time.
#
# The capture helper, eigrp4r-capture, is the capture target:
#
#   docker build --target capture -t eigrp4r-capture:latest .
#   docker run --rm --network container:NODE --cap-add NET_RAW eigrp4r-capture capture -i eth1

ARG RUBY_VERSION=4.0
FROM ruby:${RUBY_VERSION}-slim AS base

LABEL org.opencontainers.image.title="eigrp4r" \
      org.opencontainers.image.description="EIGRP in Ruby: a router and an injector, for routing labs and protocol tests" \
      org.opencontainers.image.source="https://github.com/jeanmichel-gh/eigrp4r" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"

WORKDIR /app
COPY eigrp4r.rb eigrp4r.gemspec LICENSE.txt COPYING README.md ./
COPY eigrp/ eigrp/
COPY exe/ exe/
COPY docs/ docs/
ENV PATH=/app/exe:$PATH \
    RUBYLIB=/app \
    RUBYOPT=--disable-did_you_mean

# ---- tests: docker build --target test .
# The unit tier, as CI runs it, so an image that builds is one whose
# library passes.
FROM base AS test
RUN gem install --no-document test-unit
COPY test/ test/
RUN ruby test/run_unit.rb && ruby --enable-frozen-string-literal test/run_unit.rb

# ---- capture
# routescope's packet pane runs it as IMAGE capture -i IFACE, in the
# router's network namespace (docs/capture.md). Before runtime, so a
# build with no --target still ends at eigrp4rd.
FROM base AS capture
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends tcpdump \
 && rm -rf /var/lib/apt/lists/*
ENTRYPOINT ["eigrp4r"]
CMD ["capture", "-i", "eth0"]

# ---- runtime
# iproute2 to look at the routes (ip route show proto 192) and tcpdump
# at the wire; ping for a lab's scenarios.
FROM base AS runtime
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends iproute2 tcpdump iputils-ping \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /etc/eigrp4r
ENTRYPOINT ["eigrp4rd"]
CMD ["-f", "/etc/eigrp4r/eigrp4rd.yml"]
