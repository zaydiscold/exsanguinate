// Generate a synthetic project and observe its public domain model in Ghidra.
//@category Exsanguinate
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.Map;

import com.google.gson.GsonBuilder;
import ghidra.app.script.GhidraScript;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.Project;
import ghidra.util.task.Task;

public class ArchiveJudge extends GhidraScript {
    private final ArrayList<String> folders = new ArrayList<>();
    private final ArrayList<Map<String, Object>> files = new ArrayList<>();

    private void walk(DomainFolder folder) throws Exception {
        folders.add(folder.getPathname());
        for (var file : folder.getFiles()) {
            var row = new LinkedHashMap<String, Object>();
            row.put("path", file.getPathname());
            row.put("name", file.getName());
            row.put("file_id", file.getFileID());
            row.put("content_type", file.getContentType());
            row.put("read_only", file.isReadOnly());
            row.put("version", file.getVersion());
            row.put("length", file.length());
            row.put("metadata", file.getMetadata());
            files.add(row);
        }
        for (var child : folder.getFolders()) {
            walk(child);
        }
    }

    @Override
    public void run() throws Exception {
        var args = getScriptArgs();
        var project = state.getProject();
        var root = project.getProjectData().getRootFolder();
        if (args[0].equals("prepare")) {
            var group = root.createFolder("Draft");
            group.createFolder("Empty");
            var child = group.createFolder("Nested");
            var seed = root.getFile("sample.bin");
            seed.copyTo(child, monitor).setReadOnly(true);
            seed.copyTo(group, monitor).setName("copy & test.bin");
            group.setName("Lab & café");
            var scratch = root.createFolder("Scratch");
            seed.copyTo(scratch, monitor).delete();
            scratch.delete();
        }
        walk(root);
        var result = Map.of("project", project.getName(), "folders", folders, "files", files);
        Files.writeString(Path.of(args[1]), new GsonBuilder().serializeNulls().create().toJson(result));

        if (args.length == 2) {
            println("SANG_ARCHIVE_READY");
            return;
        }
        // Ghidra's archive action is package-private. Run it headlessly on this test project.
        var ctor = Class.forName("ghidra.app.plugin.core.archive.ArchiveTask")
            .getDeclaredConstructor(Project.class, File.class);
        ctor.setAccessible(true);
        var archive = new File(args[2]);
        ((Task) ctor.newInstance(project, archive)).run(monitor);
        if (!archive.isFile()) {
            throw new IllegalStateException("ArchiveTask did not create the test archive");
        }
        println("SANG_ARCHIVE_READY");
    }
}
