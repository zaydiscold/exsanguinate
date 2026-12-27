// Export a small annotated fixture or check it after a fresh packed-file import.
//@category Exsanguinate
import java.io.File;
import java.io.OutputStream;
import java.security.DigestOutputStream;
import java.security.MessageDigest;
import ghidra.framework.store.local.ItemDeserializer;
import java.util.Arrays;
import java.util.HexFormat;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.CommentType;

public class SangPacked extends GhidraScript {
    private static final String NOTE = "Packed <data> & café\nline two";
    private static final byte[] DATA = Arrays.copyOf(
        HexFormat.of().parseHex("00117f80ff5ac3e44201deadbeef007e"), 512);

    private String note(int offset) {
        if (offset == 7) return NOTE;
        if (offset == 8) return "long record ".repeat(2000);
        if (offset == 9) return "indirect ".repeat(600);
        return "annotation " + offset;
    }

    @Override
    public void run() throws Exception {
        var memory = currentProgram.getMemory();
        var data = new byte[DATA.length];
        if (memory.getNumAddresses() != DATA.length ||
                memory.getBytes(toAddr(0), data) != DATA.length || !Arrays.equals(data, DATA)) {
            throw new IllegalStateException("Fixture byte mismatch");
        }
        var listing = currentProgram.getListing();
        var args = getScriptArgs();
        if (args[0].equals("export")) {
            for (int i = 0; i < DATA.length; ++i) {
                listing.setComment(toAddr(i), CommentType.PRE, note(i));
            }
            for (var type : CommentType.values()) {
                if (type != CommentType.PRE) listing.setComment(toAddr(7), type, type.name());
            }
            // The packed writer needs the database lock after the edit commits.
            end(true);
            try {
                currentProgram.saveToPackedFile(new File(args[1]), monitor);
            } finally {
                start();
            }
        } else {
            for (int i = 0; i < DATA.length; ++i) {
                if (!note(i).equals(listing.getComment(CommentType.PRE, toAddr(i)))) {
                    throw new IllegalStateException("Fixture annotation mismatch at " + i);
                }
            }
            for (var type : CommentType.values()) {
                if (type != CommentType.PRE && !type.name().equals(listing.getComment(type, toAddr(7)))) {
                    throw new IllegalStateException("Missing " + type);
                }
            }
        }
        var reader = new ItemDeserializer(new File(args[1]));
        try {
            var hash = MessageDigest.getInstance("SHA-256");
            reader.saveItem(new DigestOutputStream(OutputStream.nullOutputStream(), hash), monitor);
            println("SANG_PACKED " + reader.getItemName() + " " + reader.getContentType() + " " +
                reader.getFileType() + " " + reader.getLength() + " " + HexFormat.of().formatHex(hash.digest()));
        } finally {
            reader.dispose();
        }
    }
}
