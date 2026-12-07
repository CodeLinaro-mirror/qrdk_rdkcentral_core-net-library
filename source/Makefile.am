#
# Copyright 2020 Comcast Cable Communications Management, LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0
#

lib_LTLIBRARIES = libnet.la
libnet_la_CPPFLAGS = -I ${PKG_CONFIG_SYSROOT_DIR}/usr/include/libnl3/ -pthread
libnet_la_SOURCES = libnet.c libnet_util.c
libnet_la_LDFLAGS = -lnl-route-3 -lnl-3 -lnl-nf-3 -pthread

libnet_la_includedir = ${includedir}
libnet_la_include_HEADERS = libnet.h

bin_PROGRAMS = corenetlib_api
corenetlib_api_CPPFLAGS = -I ${PKG_CONFIG_SYSROOT_DIR}/usr/include/libxml2/
corenetlib_api_SOURCES = corenetlib_api.c
corenetlib_api_LDFLAGS = -lxml2
corenetlib_api_LDADD = libnet.la
