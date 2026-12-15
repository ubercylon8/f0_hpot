# Copyright 2026 The f0_hpot Authors
# SPDX-License-Identifier: Apache-2.0
#
# wixl and msitools 0.106 (Debian 13), which build and inspect the agent's
# MSI. in-container.sh builds this image from its standard input (no
# context: nothing of the checkout is sent) and runs it with no network.
# The base is pinned by digest and the packages by version; a Debian point
# release that replaces them fails the build here: move both pins together.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update \
	&& apt-get install -y --no-install-recommends \
		wixl=0.106+repack-1 wixl-data=0.106+repack-1 \
		msitools=0.106+repack-1 libmsi-1.0-0=0.106+repack-1 \
	&& rm -rf /var/lib/apt/lists/*
