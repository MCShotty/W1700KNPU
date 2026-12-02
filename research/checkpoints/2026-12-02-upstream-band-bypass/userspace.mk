# Use the package's real InstallDev target to stage the freshly built netlink library.
.PHONY: w1700k-user-layout
w1700k-user-layout:
	@$(info w1700k-layout|$(PKG_BUILD_DIR)|$(PACK_$(NPU_PACKAGE))|$(STAMP_BUILT)):

ifeq ($(PKG_NAME),libnl-tiny)
.PHONY: w1700k-libnl-dev
w1700k-libnl-dev: $(STAMP_INSTALLED)
	test -f "$(STAGING_DIR)/usr/include/libnl-tiny/netlink/netlink.h"
	test -f "$(STAGING_DIR)/usr/lib/libnl-tiny.so"
endif
