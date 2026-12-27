// Synthetic program with a nonzero image base and two 4 GiB address-map segments.
//@category Exsanguinate
import java.io.File;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.symbol.SourceType;

public class SangGzf extends GhidraScript {
    @Override
    public void run() throws Exception {
        var p = currentProgram;
        p.setImageBase(toAddr(0x140000000L), true);
        var other = toAddr(0x240002000L);
        p.getMemory().createUninitializedBlock("extra", other, 32, false);
        var main = p.getImageBase().add(3);
        createLabel(main, "data_A&B", true, SourceType.USER_DEFINED);
        createLabel(other.add(12), "otherLabel", true, SourceType.USER_DEFINED);
        p.getListing().setComment(main, CommentType.PRE, "first & café\nline two");
        p.getListing().setComment(other.add(12), CommentType.EOL, "second");
        end(true);
        try {
            p.saveToPackedFile(new File(getScriptArgs()[0]), monitor);
        } finally {
            start();
        }
        println("SANG_GZF_READY");
    }
}
