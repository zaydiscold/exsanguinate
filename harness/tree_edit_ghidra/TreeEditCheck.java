// Apply the same fixture edits through Ghidra's ProgramModule API.
//@category Exsanguinate
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Group;
import ghidra.program.model.listing.ProgramFragment;
import ghidra.program.model.listing.ProgramModule;

public class TreeEditCheck extends GhidraScript {
    private static final String STAGING = "Staging & café";

    private static void check(boolean condition, String message) {
        if (!condition) throw new IllegalStateException(message);
    }

    private static Group child(ProgramModule parent, String name) {
        return Arrays.stream(parent.getChildren()).filter(g -> g.getName().equals(name))
            .findFirst().orElseThrow(() -> new IllegalStateException("Missing child " + name));
    }

    private static String names(ProgramModule module) {
        return String.join(",", Arrays.stream(module.getChildren()).map(Group::getName).toList());
    }

    private static List<String> ranges(ProgramFragment fragment) {
        var result = new ArrayList<String>();
        for (var range : fragment.getAddressRanges()) {
            result.add(Long.toUnsignedString(range.getMinAddress().getOffset(), 16) + "-" +
                Long.toUnsignedString(range.getMaxAddress().getOffset(), 16));
        }
        return result;
    }

    private static void collect(List<String> state, String prefix, ProgramModule module) {
        for (Group group : module.getChildren()) {
            String path = prefix + "/" + group.getName();
            if (group instanceof ProgramModule folder) {
                state.add(path);
                collect(state, path, folder);
            } else {
                state.add(path + "=" + String.join(",", ranges((ProgramFragment) group)));
            }
        }
    }

    @Override public void run() throws Exception {
        String mode = getScriptArgs()[0];
        var listing = currentProgram.getListing();
        var layout = listing.getRootModule("Layout");
        var reference = listing.getRootModule("Reference");
        check(layout != null && reference != null, "Both synthetic trees must import");
        var archive = (ProgramModule) child(layout, "Archive");
        if (mode.equals("api")) {
            var code = (ProgramModule) child(layout, "Code/Hot~");
            code.setName("Code renamed");
            var split = (ProgramFragment) child(code, "Split");
            split.setName("Sparse");
            var staging = archive.createModule(STAGING);
            staging.reparent("Sparse", code);
            archive.reparent("Nested", code);
        }
        if (mode.equals("block-name")) {
            var staging = (ProgramModule) child(archive, STAGING);
            var sparse = (ProgramFragment) child(staging, "Sparse");
            check(sparse.equals(child(layout, "Sparse")), "Expected the imported fragment to retain both parents");
            check(ranges(sparse).equals(List.of("1000-1002", "1010-1013")), "Changed shared fragment ranges");
            println("TREE_EDIT_STATE Ghidra retained the block-named fragment under the root and Staging");
            println("TREE_EDIT_VERIFIED " + mode);
            return;
        }
        check(names(layout).equals("Code renamed,Archive"), "Unexpected tree root children");
        check(names((ProgramModule) child(layout, "Code renamed")).isEmpty(), "Prior folder should be empty");
        check(names(archive).equals("Middle," + STAGING + ",Nested"), "Unexpected Archive children");
        var staging = (ProgramModule) child(archive, STAGING);
        var sparse = (ProgramFragment) child(staging, "Sparse");
        check(ranges(sparse).equals(List.of("1000-1002", "1010-1013")), "Changed sparse fragment ranges");
        var nested = (ProgramModule) child(archive, "Nested");
        check(ranges((ProgramFragment) child(nested, "Tail")).equals(List.of("1014-101f")), "Changed nested tail");
        check(ranges((ProgramFragment) child(reference, "Archive")).equals(List.of("1000-101f")), "Changed other tree");
        var state = new ArrayList<String>();
        collect(state, "Layout", layout);
        collect(state, "Reference", reference);
        println("TREE_EDIT_STATE " + String.join(" | ", state));
        println("TREE_EDIT_VERIFIED " + mode);
    }
}
