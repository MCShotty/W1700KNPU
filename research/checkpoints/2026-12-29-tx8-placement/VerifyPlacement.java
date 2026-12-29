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

public class VerifyPlacement extends GhidraScript {
    private Set<String> rv32() throws Exception {
        if (!"fb13c3e964162476e9f0fca8cd60aae1f487b5973eaea62df348b000d10aa6c7"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()) ||
            currentProgram.getMemory().getMinAddress().getOffset() != 0x84000000L)
            throw new IllegalArgumentException("Expected the checked r6 image at its load address");

        // Stock extents from the RV32 atlas. The assembly rejection path ends with a
        // tail call. Use both ELF symbol sizes to keep it separate from the leaf.
        long[] starts = {0x8400f1eaL, 0x840553b6L, 0x84055000L, 0x84009da4L, 0x8400ec48L};
        int[] sizes = {830, 32, 950, 548, 450};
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
        println("PLACEMENT_INLINE tx8_dl_unpublish tx8_dl_drop " + words.length);
    }

    @Override
    public void run() throws Exception {
        String profile = getScriptArgs()[0];
        if (profile.equals("ethernet") && !"c2d2bf13e00a7414e4146ca2dbe56ff3e5577929d8e5d3c7f31e1c6714c36233"
                .equalsIgnoreCase(currentProgram.getExecutableSHA256()))
            throw new IllegalArgumentException("Expected the linked ARM64 Ethernet object");
        Set<String> required = switch (profile) {
            case "ethernet" -> Set.of("tx8_dl_start","tx8_dl_release","tx8_dl_drop",
                "tx8_dl_delta", "tx8_dl_stop", "tx8_dl_directory", "tx8_dl_hint",
                "tx8_dl_order", "tx8_dl_pick", "tx8_dl_publish", "tx8_dl_write",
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
                println("PLACEMENT_FUNCTION " + profile + " " + f.getName() + " " + f.getEntryPoint());
            }
            if (!pending.isEmpty())
                throw new IllegalStateException("Missing " + pending);
            println("PLACEMENT_OK " + profile + " " + required.size() + " " +
                    currentProgram.getExecutableSHA256());
        } finally {
            decompiler.dispose();
        }
    }
}
