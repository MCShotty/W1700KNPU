# Additional targets for the selected OpenWrt package Makefile. No module install/load.
.PHONY: npu-backports npu-radio npu-package-settings

ifeq ($(PKG_NAME),mac80211)
npu-package-settings:
	@$(info $(mac80211_config)):

npu-backports:
	cmp $(PKG_BUILD_DIR)/include/linux/ath5k_platform.h $(NPU_KERNEL_SOURCE)/include/linux/ath5k_platform.h
	$(Build/Compile)
	$(call Build/InstallDev,$(STAGING_DIR))
else ifeq ($(PKG_NAME),mt76)
npu-package-settings:
	@$(info $(PKG_MAKE_FLAGS))$(info $(NOSTDINC_FLAGS)):

npu-radio:
	+$(KERNEL_MAKE) $(PKG_JOBS) $(PKG_MAKE_FLAGS) M="$(PKG_BUILD_DIR)" \
		NOSTDINC_FLAGS="$(NOSTDINC_FLAGS)" modules
endif
