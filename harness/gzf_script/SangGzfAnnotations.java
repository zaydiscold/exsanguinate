// Annotated synthetic program plus a record-by-record oracle from Ghidra's public API.
//@category Exsanguinate
import java.io.File;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.listing.CommentType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.*;

public class SangGzfAnnotations extends GhidraScript {
    private static String addr(Address address) {
        return "0x" + Long.toHexString(address.getOffset());
    }

    private static String text(String value) {
        return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    private void record(PrintWriter out) throws Exception {
        var p = currentProgram;
        out.printf("provider\t%s:%s%n", p.getLanguageID(), p.getCompilerSpec().getCompilerSpecID());
        for (var item : p.getMetadata().entrySet()) {
            if (item.getKey().equals("Executable Location") || item.getKey().equals("FSRL")) {
                continue;
            }
            out.printf("metadata\t%s\t%s%n", text(item.getKey()), text(item.getValue()));
        }
        for (var sym : p.getSymbolTable().getAllSymbols(false)) {
            if (sym.getAddress().isMemoryAddress()) {
                var parent = sym.getParentNamespace();
                var path = parent.isGlobal() ? "" : parent.getName(true) + "::";
                var scope = parent instanceof Function ? "local" : "global";
                out.printf("symbol\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s%n", addr(sym.getAddress()),
                    text(sym.getName()), sym.getID(), sym.getSource().name(), sym.isPrimary(),
                    sym.isPinned(), text(path), scope);
            }
        }
        var marks = p.getBookmarkManager().getBookmarksIterator();
        while (marks.hasNext()) {
            var b = marks.next();
            out.printf("bookmark\t%s\t%s\t%s\t%s%n", addr(b.getAddress()), text(b.getTypeString()),
                text(b.getCategory()), text(b.getComment()));
        }
        for (var entry : p.getSymbolTable().getExternalEntryPointIterator()) {
            out.printf("entry\t%s%n", addr(entry));
        }
        for (var f : p.getFunctionManager().getFunctions(true)) {
            for (var range : f.getBody().getAddressRanges()) {
                out.printf("range\t%s\t%s\t%s\t%s%n", addr(f.getEntryPoint()), text(f.getName()),
                    addr(range.getMinAddress()), addr(range.getMaxAddress().add(1)));
            }
        }
        var refs = p.getReferenceManager();
        for (var src : refs.getReferenceSourceIterator(p.getMemory(), true)) {
            for (var r : refs.getReferencesFrom(src)) {
                if (r instanceof ExternalReference ext) {
                    var dest = ext.getExternalLocation();
                    out.printf("external\t%s\t%d\t%s\t%s\t%s\t%s%n", addr(src), r.getOperandIndex(),
                        text(dest.getLibraryName()), text(dest.getLabel()), addr(dest.getAddress()),
                        r.getSource() == SourceType.USER_DEFINED ? "y" : "n");
                    continue;
                }
                if (!r.getToAddress().isMemoryAddress()) {
                    out.println("omitted");
                    continue;
                }
                var offset = r instanceof OffsetReference or ? Long.toString(or.getOffset()) : "";
                var shift = r instanceof ShiftedReference sr ? Integer.toString(sr.getShift()) : "";
                out.printf("ref\t%s\t%s\t%d\t%d\t%s\t%s\t%d\t%s\t%s%n", addr(src), addr(r.getToAddress()),
                    r.getReferenceType().getValue(), r.getOperandIndex(), r.getSource().name(),
                    r.isPrimary(), r.getSymbolID(), offset, shift);
            }
        }
    }

    @Override
    public void run() throws Exception {
        var p = currentProgram;
        var args = getScriptArgs();
        if (args.length == 1) {
            try (var out = new PrintWriter(args[0], StandardCharsets.UTF_8)) {
                record(out);
            }
            println("GZF_REOPENED");
            return;
        }
        p.setImageBase(toAddr(0x140000000L), true);
        var base = p.getImageBase();
        var extra = toAddr(0x240002000L);
        p.getMemory().createUninitializedBlock("extra", extra, 4096, false);
        p.getMemory().getBlock(extra).setComment("uninitialized region");
        var a = new AddressSet(base, base.add(7));
        a.add(base.add(48), base.add(53));
        var functions = p.getFunctionManager();
        var split = functions.createFunction("split", base, a, SourceType.USER_DEFINED);
        functions.createFunction("middle", base.add(24), new AddressSet(base.add(24), base.add(31)),
            SourceType.USER_DEFINED);
        p.getSymbolTable().addExternalEntryPoint(base);
        var label = createLabel(extra.add(12), "item", true, SourceType.USER_DEFINED);
        label.setPinned(true);
        var syms = p.getSymbolTable();
        var outer = syms.createNameSpace(p.getGlobalNamespace(), "Outer", SourceType.USER_DEFINED);
        var inner = syms.createNameSpace(outer, "Inner", SourceType.USER_DEFINED);
        syms.createLabel(extra.add(12), "alternate", inner, SourceType.IMPORTED);
        syms.createLabel(base.add(51), "local_tail", split, SourceType.USER_DEFINED);
        var marks = p.getBookmarkManager();
        marks.setBookmark(base.add(1), "Note", "Exsanguinate", "");
        marks.setBookmark(base.add(1), "Warning", "A & B", "message <one>");
        marks.setBookmark(base.add(53), "Note", "Tail", "split tail");
        marks.setBookmark(extra.add(12), "Review", "café", "verify \"two\"");
        p.getListing().setComment(base.add(24), CommentType.EOL, "second");
        p.getListing().setComment(base.add(24), CommentType.PRE, "first");
        var refs = p.getReferenceManager();
        var ref = refs.addMemoryReference(base.add(1), extra.add(12), RefType.READ,
            SourceType.USER_DEFINED, 0);
        refs.setAssociation(label, ref);
        refs.addMemoryReference(base.add(1), extra.add(16), RefType.READ, SourceType.IMPORTED, 0);
        refs.addMemoryReference(base.add(3), base.add(24), RefType.UNCONDITIONAL_CALL,
            SourceType.ANALYSIS, -1);
        refs.addOffsetMemReference(base.add(53), extra.add(11), false, -1, RefType.WRITE,
            SourceType.USER_DEFINED, 1);
        refs.addShiftedMemReference(base.add(24), extra.add(16), 2, RefType.READ,
            SourceType.USER_DEFINED, 2);
        refs.addRegisterReference(base.add(25), 1, p.getRegister("EAX"), RefType.READ,
            SourceType.USER_DEFINED);
        refs.addMemoryReference(base.add(8), extra, RefType.DATA, SourceType.DEFAULT, 0);
        var external = p.getExternalManager().addExtFunction("demoLibrary", "sampleEntry",
            toAddr(0xabc12345L), SourceType.IMPORTED);
        refs.addExternalReference(base.add(30), 0, external, SourceType.USER_DEFINED, RefType.DATA);
        // Ghidra switches from inline data to a separate table at 1,700 references.
        for (int i = 0; i < 1705; ++i) {
            refs.addMemoryReference(base.add(27), extra.add(100 + i), RefType.READ,
                SourceType.USER_DEFINED, 0);
        }
        end(true);
        try {
            p.saveToPackedFile(new File(args[0]), monitor);
            try (var out = new PrintWriter(args[1], StandardCharsets.UTF_8)) {
                record(out);
            }
        } finally {
            start();
        }
        println("SANG_GZF_ANNOTATED");
    }
}
