// Verifies the synthetic PROGRAM fixture in a fresh Ghidra program.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.Pointer;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Parameter;
import ghidra.program.model.listing.Variable;

import java.util.Arrays;

public class PrototypeEditCheck extends GhidraScript {
    private void require(boolean condition, String message) {
        if (!condition) {
            throw new IllegalStateException(message);
        }
    }

    private void parameter(Function function, int index, String name, String type, int size) {
        Parameter parameter = function.getParameter(index);
        require(parameter != null && parameter.getName().equals(name) &&
            parameter.getDataType().getDisplayName().equals(type) && parameter.getLength() == size,
            "unexpected parameter " + index + " in " + function.getPrototypeString(false, false));
    }

    @Override
    public void run() throws Exception {
        String mode = getScriptArgs()[0];
        Function target = getFunctionAt(toAddr(0x400000));
        Function neighbor = getFunctionAt(toAddr(0x400020));
        require(target != null && target.getName().equals("inspect_me"),
            "target name: " + (target == null ? "missing" : target.getName(true)));
        require(neighbor != null && neighbor.getName().equals("inspect_me"),
            "neighbor name: " + (neighbor == null ? "missing" : neighbor.getName(true)));
        require(target.getBody().getNumAddresses() == 4 &&
            target.getBody().contains(toAddr(0x400010)), "target body");
        require("keep this comment".equals(target.getComment()) &&
            "keep this too".equals(target.getRepeatableComment()), "target comments");

        Variable local = target.getStackFrame().getVariableContaining(-16);
        require(local != null && local.getName().equals("slot") && local.getLength() == 4 &&
            "keep this local".equals(local.getComment()), "stack local");
        require(neighbor.getReturnType().getDisplayName().equals("int") &&
            neighbor.getParameterCount() == 1 && !neighbor.hasVarArgs(), "neighbor signature");
        parameter(neighbor, 0, "other", "short", 2);
        byte[] bytes = new byte[4];
        require(currentProgram.getMemory().getBytes(toAddr(0x401000), bytes) == bytes.length &&
            Arrays.equals(bytes, new byte[] {0x11, 0x22, 0x33, 0x44}), "sidecar bytes");

        if (mode.equals("after")) {
            require(target.getReturnType() instanceof Pointer, "target pointer return");
            Pointer result = (Pointer) target.getReturnType();
            require(result.getLength() == 8 && result.getDataType().getLength() == 8 &&
                result.getDataType().getDisplayName().equals("ulonglong"), "target pointee type");
            require(target.getParameterCount() == 2 && target.hasVarArgs(), "target parameter count and varargs");
            parameter(target, 0, "count", "uint", 4);
            parameter(target, 1, "label", "char *", 8);
        }
        else {
            require(mode.equals("before"), "unsupported verification mode");
            require(target.getReturnType().getDisplayName().equals("int") &&
                target.getParameterCount() == 1 && !target.hasVarArgs(), "original target signature");
            parameter(target, 0, "before", "short", 2);
        }
        println("PROTOTYPE_EDIT_OK " + mode + " " + target.getPrototypeString(false, false));
    }
}
