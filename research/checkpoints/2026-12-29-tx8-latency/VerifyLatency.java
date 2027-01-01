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

public class VerifyLatency extends GhidraScript {
    private Set<String> rv32() throws Exception {
        if (!"bd72e29a3d33d8486093a40ef2257f5a3dad89cb6390a4b35b8b519bbb121adf"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()) ||
            currentProgram.getMemory().getMinAddress().getOffset() != 0x84000000L)
            throw new IllegalArgumentException("Expected the checked r6 image at its load address");

        // Stock extents from the RV32 atlas. The assembly rejection path ends with a
        // tail call. Use ELF extents to separate the submitter and both returns.
        long[] starts = {0x8400f1eaL, 0x8405540cL, 0x84055600L, 0x84055000L, 0x84009da4L, 0x8400ec48L};
        int[] sizes = {830, 32, 638, 1036, 548, 450};
        String[] names = {"band_forward", "tx8_cdm4_rejected", "w1700k_cdm4_submit", "w1700k_cdm4_forward",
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

    private void checkUnpublish(Function parent) throws Exception {
        // LLVM emits DW_TAG_inlined_subroutine for tx8_dl_unpublish
        // at [0x4142c4,0x414370). Check its two ordered zero stores
        // and both readbacks inside tx8_dl_drop on the linked object.
        long[] offsets = {0x41431c, 0x414320, 0x414324, 0x414328,
                          0x41432c, 0x414330, 0x414344, 0x41435c};
        int[] words = {0xd50332bf, 0x2a1f03e9, 0x9100110a, 0xb9000149,
                       0xd50332bf, 0xb9000109, 0xb9400129, 0xb9400108};
        for (int i = 0; i < offsets.length; ++i) {
            var a = toAddr(offsets[i]);
            if (!parent.getBody().contains(a) || getInstructionAt(a) == null ||
                currentProgram.getMemory().getInt(a) != words[i])
                throw new IllegalStateException("Unexpected inline revocation at " + a);
        }
        println("LATENCY_INLINE tx8_dl_unpublish tx8_dl_drop " + words.length);
    }

    private void checkSignal(Function parent) throws Exception {
        // mt7996_tx8_rssi_sample is inlined. Check the packed sample load,
        // elapsed and hold limits, shifts and publication in the caller.
        long[] offsets = {0x418bd0, 0x418bd4, 0x418c10, 0x418c20, 0x418c30,
                          0x418c38, 0x418c3c, 0x418c4c, 0x418c50, 0x418be4};
        int[] words = {0xf941ab8a, 0x3101b81f, 0x31013c1f, 0xf1013d7f, 0xf103e99f,
                       0xd368fd49, 0x52800faa, 0xd3585d29, 0xd3787d08, 0xf901ab88};
        for (int i = 0; i < offsets.length; ++i) {
            var a = toAddr(offsets[i]);
            if (!parent.getBody().contains(a) || getInstructionAt(a) == null ||
                currentProgram.getMemory().getInt(a) != words[i])
                throw new IllegalStateException("Unexpected inline signal path at " + a);
        }
        println("LATENCY_INLINE mt7996_tx8_rssi_sample mt7996_mcu_get_per_sta_info " + words.length);
    }

    @Override
    public void run() throws Exception {
        String profile = getScriptArgs()[0];
        if (profile.equals("ethernet") && !"e20ff2790a71e48e5a0c1a32ab1feee5b034cd1112893ea42a325ea6539a0b97"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()))
            throw new IllegalArgumentException("Expected the linked ARM64 Ethernet object");
        if (profile.equals("mt76") && !"98bfb6146067eadbcbbf76b00ef5f54c28206a1999cc4e1c9d7ba77b2cfcc437"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()))
            throw new IllegalArgumentException("Expected the linked ARM64 radio object");
        Set<String> required = switch (profile) {
            case "mt76" -> Set.of("mt7996_tx8_latency", "mt7996_tx8_txq_select",
                "mt7996_mcu_get_per_sta_info", "mt7996_tx_prepare_skb", "mt7996_tx8_air_link",
                "mt7996_tx8_air_phy", "mt76_txq_send_burst", "mt76_txq_submit",
                "mt76_dma_tx_queue_skb", "mt76_txq_schedule", "mt7996_tx8_ps_update",
                "mt7996_mcu_set_peer_mld", "mt7996_mac_sta_change_links", "mt7996_mac_tx_free");
            case "ethernet" -> Set.of("tx8_dl_start","tx8_dl_release","tx8_dl_drop",
                "tx8_dl_delta", "tx8_dl_stop", "tx8_dl_directory", "tx8_dl_hint",
                "tx8_dl_order", "tx8_dl_pick", "tx8_dl_fallback", "tx8_dl_publish", "tx8_dl_write",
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
                if (f.getName().equals("tx8_dl_drop"))
                    checkUnpublish(f);
                if (f.getName().equals("mt7996_mcu_get_per_sta_info"))
                    checkSignal(f);
                println("LATENCY_FUNCTION " + profile + " " + f.getName() + " " + f.getEntryPoint());
            }
            if (!pending.isEmpty())
                throw new IllegalStateException("Missing " + pending);
            println("LATENCY_OK " + profile + " " + required.size() + " " +
                    currentProgram.getExecutableSHA256());
        } finally {
            decompiler.dispose();
        }
    }
}
