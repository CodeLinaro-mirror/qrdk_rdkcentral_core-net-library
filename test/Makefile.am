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
AM_CFLAGS =

AM_CXXFLAGS = -std=c++11

ACLOCAL_AMFLAGS = -I m4

bin_PROGRAMS = libnet_gtest.bin

dist_noinst_DATA = neighbour_failure_runtime_test.sh

check_LTLIBRARIES = libfail_neighbour_alloc.la
libfail_neighbour_alloc_la_SOURCES = fail_neighbour_alloc.c
libfail_neighbour_alloc_la_CPPFLAGS = -I${PKG_CONFIG_SYSROOT_DIR}/usr/include/libnl3/
libfail_neighbour_alloc_la_LDFLAGS = -module -avoid-version -ldl \
    -rpath $(abs_builddir)

libnet_gtest_bin_CPPFLAGS = -I$(PKG_CONFIG_SYSROOT_DIR)$(includedir)/gtest \
                            -I${PKG_CONFIG_SYSROOT_DIR}/usr/include/libnl3/ \
                            -I${top_srcdir}/gtest/include \
                            -I${top_srcdir}/source \
                            -I${top_srcdir}/source/include \
                            -I$(PKG_CONFIG_SYSROOT_DIR)$(includedir)/ccsp

libnet_gtest_bin_SOURCES = libnet_test.cpp gtest_main.cpp TestEnvironment.hpp TestUtils.cpp TestUtils.hpp
libnet_gtest_bin_LDFLAGS = -lgtest -lgmock -lgcov -pthread
libnet_gtest_bin_LDADD = ${top_builddir}/source/libnet.la -lnl-route-3 -lnl-3
