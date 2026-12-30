// Verify only the pinned offline ELF images and the checked r6 CODE.
// No disassembly or decompiled text is exported.
// @category W1700K
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.pcode.JumpTable;
import java.util.ArrayList;
import ghidra.program.model.symbol.SourceType;
import java.util.HashSet;
import java.util.Set;

public class VerifyMainline extends GhidraScript {
    private void requireImage(String digest) {
        if (!digest.equalsIgnoreCase(currentProgram.getExecutableSHA256()))
            throw new IllegalArgumentException("Image differs from the emulation input");
    }

    private void edge(long source, long target) {
        var call = getInstructionAt(toAddr(source));
        if (call == null || !call.getFlowType().isCall() || call.getFlows().length != 1 ||
                !call.getFlows()[0].equals(toAddr(target)))
            throw new IllegalStateException("Unexpected call at " + toAddr(source));
        println("MAINLINE_CALL " + toAddr(source) + " " + toAddr(target));
    }

    private static final String EHT = "_cfg80211_calculate_bitrate_eht_uhr";
    private static final String RADIO_HASH =
        "e2dbf4e83d305e9e1a52190bfa579f0920fe2c03cb87997d191d9b8bb5e65423";
    private static final long ENTRY = 0x456258;
    private static final long TABLE = 0x46fe10;

    // Before normal analysis, provide the bounded destinations that the
    // switch analyzer could not infer. Check both the limit and dispatch,
    // and read the actual signed offsets. eht_rates.py exercises every slot.
    private void annotateRates() throws Exception {
        requireImage(RADIO_HASH);
        var mem = currentProgram.getMemory();
        var entry = toAddr(ENTRY);
        var branch = entry.add(0xec);
        if (mem.getInt(entry.add(0x18)) != 0x7100405f ||
            mem.getInt(entry.add(0x1c)) != 0x54001602 ||
            mem.getInt(entry.add(0xe0)) != 0x1000000c ||
            mem.getInt(entry.add(0xe4)) != 0xb8a2796d ||
            mem.getInt(entry.add(0xe8)) != 0x8b0d018c ||
            mem.getInt(branch) != 0xd61f0180)
            throw new IllegalStateException("Changed EHT dispatch");
        var destinations = new ArrayList<Address>();
        for (int ru = 0; ru < 16; ru++) {
            int offset = mem.getInt(toAddr(TABLE + ru * 4));
            if ((offset & 3) != 0 || offset < 0x10 || offset >= 0x318 - 0xe0)
                throw new IllegalStateException("Out-of-bounds EHT destination " + ru);
            destinations.add(entry.add(0xe0 + offset));
        }
        var f = getFunctionAt(entry);
        if (f == null)
            f = currentProgram.getFunctionManager().createFunction(EHT, entry,
                new AddressSet(entry, entry.add(0x317)), SourceType.USER_DEFINED);
        f.setBody(new AddressSet(entry, entry.add(0x317)));
        disassemble(entry);
        for (var destination : destinations)
            disassemble(destination);
        if (!EHT.equals(f.getName()) || new HashSet<>(destinations).size() != 16)
            throw new IllegalStateException("Unexpected EHT table");
        new JumpTable(branch, destinations, true, 0).writeOverride(f);
        println("MAINLINE_EHT " + branch + " " + destinations.size());
    }

    private Set<String> radio() {
        requireImage(RADIO_HASH);
        // AP classifier, forwarding lookup and shared placement policy.
        edge(0x45191c, 0x453984);
        edge(0x40d770, 0x4268b8);
        edge(0x4260c8, 0x426344);
        edge(0x426e0c, 0x426344);
        edge(0x426bfc, 0x426f10);
        edge(0x426484, 0x426f10);
        edge(0x41e0a4, 0x41e130);
        edge(0x41e0fc, 0x41e130);
        return Set.of("mt7996_net_fill_forward_path", "mt7996_mac_sta_change_links",
            "mt7996_tx8_peer_transition", "mt7996_tx8_transition", "mt7996_tx8_mld_path",
            "mt7996_mcu_get_chan_mib_info", "mt7996_tx8_survey",
            "mt7996_tx8_txq_select", "mt7996_tx8_move", "mt7996_tx8_choose", "mt7996_tx8_str",
            "mt7996_mcu_set_peer_mld", "mt7996_mcu_get_per_sta_rssi", "mt7996_set_sta_ttlm",
            "mt7996_tx_prepare_skb", "mt76_txq_schedule", "mt76_txq_submit",
            "ieee80211_netdev_fill_forward_path", "cfg80211_dscp_to_up", EHT);
    }

    private Set<String> ethernet() {
        requireImage("c296f20b4f9e3aea884ecaf792051a33ecf449a78d0f972cb802d03e38e64cb6");
        // TC registration, both L3 and L2 admission sites, commit, accounting and removal.
        edge(0x418e5c, 0x418fec);
        edge(0x40fbe4, 0x412ecc);
        edge(0x410188, 0x414ef8);
        edge(0x410724, 0x414ef8);
        edge(0x410544, 0x414538);
        edge(0x410738, 0x414538);
        edge(0x410a84, 0x4150a0);
        edge(0x413cf8, 0x41402c);
        edge(0x416388, 0x40ca90);
        edge(0x40cb5c, 0x40cd34);
        return Set.of("airoha_qdma_rx_napi_poll", "airoha_ppe_setup_tc_block_cb",
            "airoha_tx8_snapshot", "airoha_ppe_debugfs_foe_show", "airoha_foe_start", "airoha_foe_next",
            "airoha_ppe_check_skb", "airoha_ppe_foe_flow_commit_entry",
            "airoha_ppe_foe_remove_flow", "airoha_ppe_foe_commit_entry", "tx8_mld_resolve",
            "tx8_dl_sample", "tx8_dl_attach", "tx8_dl_release", "tx8_dl_drop",
            "nf_flow_rule_route_ipv4", "nf_flow_rule_route_ipv6", "nf_flow_offload_rule_alloc",
            "test_route");
    }

    private Set<String> rv32() throws Exception {
        requireImage("bd72e29a3d33d8486093a40ef2257f5a3dad89cb6390a4b35b8b519bbb121adf");
        if (currentProgram.getMemory().getMinAddress().getOffset() != 0x84000000L)
            throw new IllegalArgumentException("Incorrect raw load address");
        long[] starts = {0x8400f1eaL, 0x8405540cL, 0x84055600L, 0x84055000L, 0x84009da4L, 0x8400ec48L};
        int[] sizes = {830, 32, 638, 1036, 548, 450};
        String[] names = {"band_forward", "tx8_cdm4_rejected", "w1700k_cdm4_submit",
            "w1700k_cdm4_forward", "rx_service", "rx_worker"};
        for (int i = 0; i < starts.length; ++i) {
            var a = toAddr(starts[i]);
            disassemble(a);
            currentProgram.getFunctionManager().createFunction(names[i], a,
                new AddressSet(a, a.add(sizes[i] - 1)), SourceType.USER_DEFINED);
        }
        return Set.of(names);
    }

    @Override
    public void run() throws Exception {
        String profile = getScriptArgs()[0];
        if (profile.equals("eht")) {
            annotateRates();
            return;
        }
        Set<String> required = switch (profile) {
            case "mt76" -> radio();
            case "rates" -> Set.of(EHT);
            case "ethernet" -> ethernet();
            case "rv32" -> rv32();
            default -> throw new IllegalArgumentException(profile);
        };
        var pending = new HashSet<>(required);
        var decompiler = new DecompInterface();
        try {
            if (!decompiler.openProgram(currentProgram))
                throw new IllegalStateException("Decompiler could not open image");
            for (var f : currentProgram.getFunctionManager().getFunctions(true)) {
                if (!pending.remove(f.getName()))
                    continue;
                var result = decompiler.decompileFunction(f, 90, monitor);
                if (!result.decompileCompleted() || result.getDecompiledFunction() == null)
                    throw new IllegalStateException(f.getName());
                if (f.getName().equals(EHT)) {
                    var tables = result.getHighFunction().getJumpTables();
                    if (tables.length != 1 || tables[0].getCases().length != 16)
                        throw new IllegalStateException("Unresolved EHT switch");
                }
                println("MAINLINE_FUNCTION " + profile + " " + f.getName() + " " + f.getEntryPoint());
            }
            if (!pending.isEmpty())
                throw new IllegalStateException("Missing " + pending);
            println("MAINLINE_OK " + profile + " " + required.size() + " " +
                    currentProgram.getExecutableSHA256());
        } finally {
            decompiler.dispose();
        }
    }
}
