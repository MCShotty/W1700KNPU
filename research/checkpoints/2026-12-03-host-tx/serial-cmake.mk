# GNU make reads MAKEFILES before the package Makefile. Limit only CMake's
# direct bootstrap Ninja; OpenWrt's ordinary NINJA recipe already uses -j1.
ifneq ($(filter %/tools/cmake,$(CURDIR)),)
ifeq ($(strip $(MAKE_JOBSERVER)),)
override HOST_CONFIGURE_CMD = $(BASH) ./configure --parallel=1
endif
endif
