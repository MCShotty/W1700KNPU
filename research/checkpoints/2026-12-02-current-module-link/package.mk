# Additional targets after an unmodified, selected OpenWrt package or target Makefile.
.PHONY: npu-package-list npu-package-archive npu-package-abi

npu-package-list:
	@$(foreach p,$(IPKGS),$(info npu-package|$(p)|$(PACK_$(p))|$(IDEPEND_$(p))|$(Package/$(p)/DEPENDS))):

ifneq ($(NPU_PACKAGE),)
ifeq ($(filter $(NPU_PACKAGE),$(IPKGS)),)
$(error Requested package is not selected: $(NPU_PACKAGE))
endif
ifeq ($(strip $(PACK_$(NPU_PACKAGE))),)
$(error Selected package has no native archive target)
endif
npu-package-archive: $(PACK_$(NPU_PACKAGE))
endif

npu-package-abi:
	$(if $(strip $(value Kernel/Configure/Default)),,$(error Missing OpenWrt kernel configure recipe))
	$(Kernel/Configure/Default)
