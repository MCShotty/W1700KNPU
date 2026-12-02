# Compile only the three changed MT7996 translation units with the package flags.
.PHONY: w1700k-bypass-objects
w1700k-bypass-objects:
	+$(KERNEL_MAKE) $(PKG_JOBS) $(PKG_MAKE_FLAGS) M="$(PKG_BUILD_DIR)" \
		NOSTDINC_FLAGS="$(NOSTDINC_FLAGS)" mt7996/main.o mt7996/init.o mt7996/mmio.o
