// Verify the functions used in this checkpoint without exporting decompiled data.
// Use -readOnly and one argument from the switch below. For rv32, import the raw
// checked CODE.bin at 84000000 with RISCV:LE:32:default and -noanalysis.
// @category W1700K
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import java.util.HashSet;
import java.util.Set;

public class VerifyScale extends GhidraScript {
    private Set<String> rv32() throws Exception {
        if (!"62f9eca70774f6404e6a15a7bf55e1d1ad343b9b3bf6f54451dcd47149e738b0"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()) ||
            currentProgram.getMemory().getMinAddress().getOffset() != 0x84000000L)
            throw new IllegalArgumentException("Expected the checked r6 image at its load address");

        // Stock extents from the RV32 atlas. The assembly rejection path ends with a
        // tail call. Use both ELF symbol sizes to keep it separate from the leaf.
        long[] starts = {0x8400f1eaL, 0x84055212L, 0x84055000L, 0x84009da4L, 0x8400ec48L};
        int[] sizes = {830, 32, 530, 548, 450};
        String[] names = {"band_forward", "tx8_cdm4_rejected", "w1700k_cdm4_forward",
                          "rx_service", "rx_worker"};
        for (int i = 0; i < starts.length; ++i) {
            var addr = toAddr(starts[i]);
            disassemble(addr);
            var range = new AddressSet(addr, addr.add(sizes[i] - 1));
            currentProgram.getFunctionManager().createFunction(
                names[i], addr, range, SourceType.USER_DEFINED);
        }
        return Set.of(names);
    }

    @Override
    public void run() throws Exception {
        String profile = getScriptArgs()[0];
        Set<String> required = switch (profile) {
            case "factory" -> Set.of("UniCmdStaRecMldSetup", "UniCmdStaRecEhtMld",
                "mld_entry_link_select", "hc_get_peer_mld", "hc_get_peer_mld_by_tid",
                "pre_cfg_add_peer_mld_sta_info", "pre_cfg_add_peer_mld_ap_info",
                "MacTableLookupForTx", "mtf_txs_handler", "ParseTxSPacket_v2");
            case "hif" -> Set.of("mtk_wsys_unregister_mld_sta_entry", "FUN_001080f0",
                "bmac_write_mac_txd", "bmac_write_hif_txp",
                "bmac_write_hif_txp_v2", "bmac_write_hif_txp_v3", "mtk_ge_tx_data",
                "mtk_wsys_update_mld_sta_mld_id", "mtk_wsys_register_mld_sta_entry");
            case "mt76" -> Set.of("mt7996_tx8_partner", "mt7996_mcu_rx_event",
                "mt7996_mcu_set_peer_mld", "mt7996_mcu_update_mld_sta",
                "mt7996_mac_sta_change_links", "mt7996_tx8_air_link",
                "mt7996_net_fill_forward_path", "mt7996_mac_sta_links_sync",
                "mt7996_mcu_sta_mld_setup_tlv", "mt7996_tx8_txq_select", "mt7996_tx8_air_phy",
                "mt7996_get_tx_wcid", "mt7996_tx_prepare_skb", "mt7996_rx_check",
                "mt7996_mac_tx_free", "mt7996_mac_add_txs", "mt76_dma_tx_cleanup",
                "mt76_npu_check_ppe");
            case "ethernet" -> Set.of("tx8_dl_start","tx8_dl_release","tx8_dl_drop",
                "tx8_dl_delta", "tx8_dl_stop",
                "airoha_qdma_rx_napi_poll", "airoha_ppe_check_skb",
                "tx8_dl_sample", "tx8_dl_attach");
            case "rv32" -> rv32();
            default -> throw new IllegalArgumentException(profile);
        };
        var pending = new HashSet<>(required);
        var decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram))
                throw new IllegalStateException("Cannot start decompiler");
            for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (!pending.remove(f.getName()))
                    continue;
                var result = decompiler.decompileFunction(f, 90, monitor);
                if (!result.decompileCompleted() || result.getDecompiledFunction() == null)
                    throw new IllegalStateException(f.getName());
                println("AIR_FUNCTION " + profile + " " + f.getName() + " " + f.getEntryPoint());
            }
            if (!pending.isEmpty())
                throw new IllegalStateException("Missing " + pending);
            println("AIR_OK " + profile + " " + required.size() + " " +
                    currentProgram.getExecutableSHA256());
        } finally {
            decompiler.dispose();
        }
    }
}
