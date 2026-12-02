# GNU make reads MAKEFILES before the package Makefile. Limit only CMake's
# direct bootstrap Ninja; OpenWrt's ordinary NINJA recipe already uses -j1.
# OpenWrt recursively invokes the first real makefile for prerequisite checks.
MAKEFILE_LIST := $(filter-out $(lastword $(MAKEFILE_LIST)),$(MAKEFILE_LIST))
ifneq ($(filter %/tools/cmake,$(CURDIR)),)
ifeq ($(strip $(MAKE_JOBSERVER)),)
override HOST_CONFIGURE_CMD = $(BASH) ./configure --parallel=1
endif
endif
