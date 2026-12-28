// Check the database through Ghidra, then exercise edits in the temporary project.
//@category Exsanguinate
import ghidra.app.script.GhidraScript;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.CommentType;

public class SangGzfEditCheck extends GhidraScript {
    @Override
    public void run() throws Exception {
        var db = ((ProgramDB) currentProgram).getDBHandle();
        var table = db.getTable("Comments");
        int expected = Integer.parseInt(getScriptArgs()[0]);
        if (table == null || table.getRecordCount() != expected || !db.isConsistent(monitor)) {
            throw new AssertionError("Inconsistent database or comment count");
        }
        var listing = currentProgram.getListing();
        var at = currentProgram.getImageBase().add(63);
        if (listing.getComment(CommentType.POST, at) != null) {
            throw new AssertionError("Expected unused test address");
        }
        String text = "fresh".repeat(1000);
        listing.setComment(at, CommentType.POST, text);
        if (!text.equals(listing.getComment(CommentType.POST, at)) ||
                table.getRecordCount() != expected + 1 || !table.isConsistent(monitor)) {
            throw new AssertionError("Ghidra could not insert into the edited table");
        }
        listing.setComment(at, CommentType.POST, null);
        if (table.getRecordCount() != expected || !db.isConsistent(monitor)) {
            throw new AssertionError("Ghidra could not remove the test comment");
        }
        println("GZF_TREE_CONSISTENT");
    }
}
