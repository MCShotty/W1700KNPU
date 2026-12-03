#include "../2026-12-04-fwdl-retirement/layout.c"
#include "ram-layout.inc"

static_assert(sizeof(struct mt7996_fw_trailer) == 36);
FIELD(mt7996_fw_trailer, n_region, 2, 1);
FIELD(mt7996_fw_trailer, fw_ver, 7, 10);
FIELD(mt7996_fw_trailer, build_date, 17, 15);
static_assert(sizeof(struct mt7996_fw_region) == 40);
FIELD(mt7996_fw_region, addr, 16, 4);
FIELD(mt7996_fw_region, len, 20, 4);
FIELD(mt7996_fw_region, feature_set, 24, 1);
FIELD(wiphy, fw_version, 193, 32);
static_assert(MT7996_RAM_TYPE_WM == 0 && MT7996_RAM_TYPE_WA == 1 && MT7996_RAM_TYPE_DSP == 2);
static_assert(MCU_CMD_TARGET_ADDRESS_LEN_REQ == 1 && MCU_CMD_FW_START_REQ == 2);
static_assert(FW_START_OVERRIDE == 1 && FW_START_WORKING_PDA_CR4 == 4 && FW_START_WORKING_PDA_DSP == 8);
static_assert(FW_FEATURE_OVERRIDE_ADDR == 32 && DL_MODE_WORKING_PDA_CR4 == 16);
static_assert(MT_TOP_MISC == 0xe00f0 && MT_TOP_MISC_FW_STATE == 7 && FW_STATE_RDY == 7);
