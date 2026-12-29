// Re-run the MT7996 factory profile branches with independent symbolic contexts.
//@category W1700K
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.plugin.core.analysis.ConstantPropagationContextEvaluator;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.util.SymbolicPropogator;
import java.nio.charset.StandardCharsets;

public class VerifyGemtekAcm extends GhidraScript {
    private Address text;

    private void check(boolean value, String reason) {
        if (!value) throw new IllegalStateException(reason);
    }

    private long constant(SymbolicPropogator p, Address pc, int index) {
        var value = p.getRegisterValue(pc, currentProgram.getRegister("x" + index));
        check(value != null && !value.isRegisterRelativeValue(), pc + " unknown x" + index);
        return value.getValue();
    }

    private void call(long first, long last, String name, String key) throws Exception {
        var start = text.add(first);
        var pc = text.add(last);
        var window = new AddressSet(start, pc.add(3));
        if (getInstructionAt(start) == null) {
            check(new DisassembleCommand(start, window, true).applyTo(currentProgram, monitor),
                  "Could not disassemble " + start);
        }
        Instruction ins = getInstructionAt(pc);
        check(ins != null && ins.getFlowType().isCall() && ins.getFlows().length == 1,
              "No direct call at " + pc);
        var dest = ins.getFlows()[0];
        check(java.util.Arrays.stream(currentProgram.getSymbolTable().getSymbols(dest)).anyMatch(s -> name.equals(s.getName())),
              "Wrong relocation at " + pc + " to " + dest);
        // A separate allocator for each straight-line argument setup avoids exhausting
        // Ghidra's offset-space IDs on the 60 KiB surrounding function.
        var p = new SymbolicPropogator(currentProgram, true);
        var visited = p.flowConstants(start, window,
            new ConstantPropagationContextEvaluator(monitor), true, monitor);
        for (Address a = start; a.compareTo(pc) <= 0; a = a.add(4))
            check(visited.contains(a), "Propagation missed " + a);
        long x0 = constant(p, pc, 0);
        if (key != null) {
            byte[] raw = new byte[key.length()+1];
            check(currentProgram.getMemory().getBytes(toAddr(x0), raw) == raw.length &&
                  new String(raw, StandardCharsets.US_ASCII).equals(key+"\0"), "Wrong key at " + pc);
            check(constant(p, pc, 2) == 32 && constant(p, pc, 4) == 1, "Bad key arguments");
            println("ACM_SITE " + pc + " " + name + " key=" + key + " size=32 trim=1");
        } else {
            check(x0 == 0 && constant(p, pc, 1) == 12 && constant(p, pc, 2) == 4 &&
                  constant(p, pc, 4) == 1899, "Bad debug arguments");
            println("ACM_SITE " + pc + " " + name + " category=12 level=4 line=1899");
        }
    }

    public void run() throws Exception {
        check(currentProgram.getExecutableSHA256().equalsIgnoreCase(
            "40c8f974ad7317776f602c069c009d1f0d5d939d622ccdee275423fad1e35cb0"),
            "Expected WXK001-05.00.30.82 mt_wifi.ko");
        MemoryBlock block = currentProgram.getMemory().getBlock(".text");
        text = block.getStart();
        check(java.util.Arrays.stream(currentProgram.getSymbolTable().getSymbols(text.add(0x179c90))).anyMatch(s ->
              s.getName().equals("RTMPSetProfileParameters")), "Wrong function");
        String[] suffixes = {"Aifsn","Cwmin","Cwmax","Txop","ACM"};
        for (int i = 0; i < 5; i++) {
            long ap = 0x183d80 + i * 32;
            long bss = 0x183e88 + i * 32;
            call(ap, ap + 24, "RTMPGetKeyParameter", "AP" + suffixes[i]);
            call(bss, bss + 24, "RTMPGetKeyParameter", "BSS" + suffixes[i]);
        }
        call(0x183f4c, 0x183f6c, "mtwf_dbg_prt", null);
        println("ACM_VERIFIED 11 sites");
    }
}
