// Exercise the installed Ghidra exporters on the saved sample, without starting the UI.
import java.nio.file.*;
import java.util.*;

import com.google.gson.*;
import ghidra.graph.exporter.*;
import ghidra.service.graph.*;
import org.jgrapht.graph.*;
import org.jgrapht.nio.graphml.GraphMLImporter;

class GraphioReference {
    static String text(JsonObject row, String key) {
        return row.get(key).getAsString();
    }

    static AttributedGraph graph() {
        return new AttributedGraph("Sample", new EmptyGraphType(), "Saved project", false);
    }

    static void export(AttributedGraph graph, String stem) throws Exception {
        // Also require the bundled JGraphT importer to accept the native GraphML with XSD validation.
        var reader = new GraphMLImporter<String, DefaultEdge>();
        reader.setSchemaValidation(true);
        reader.setVertexFactory(id -> id);
        var parsed = new DirectedPseudograph<String, DefaultEdge>(DefaultEdge.class);
        try (var in = Files.newBufferedReader(Path.of(stem + ".graphml"))) {
            reader.importGraph(parsed, in);
        }
        if (parsed.vertexSet().size() != graph.getVertexCount() ||
            parsed.edgeSet().size() != graph.getEdgeCount()) {
            throw new AssertionError("Different graph size for " + stem);
        }
        new GraphMlGraphExporter().exportGraph(graph, Path.of(stem + ".ref.graphml").toFile());
        new DotGraphExporter().exportGraph(graph, Path.of(stem + ".ref.dot").toFile());
    }

    public static void main(String[] args) throws Exception {
        var root = JsonParser.parseString(Files.readString(Path.of("sample.json"))).getAsJsonObject();
        var functions = root.getAsJsonArray("functions");
        var program = graph();
        for (var item : functions) {
            var f = item.getAsJsonObject();
            String address = text(f, "address");
            var v = program.addVertex("f_" + address, text(f, "name"));
            v.setVertexType("Function");
            v.setAttribute("address", address);
            if (f.has("end")) v.setAttribute("end", text(f, "end"));
        }
        for (var item : functions) {
            var f = item.getAsJsonObject();
            String address = text(f, "address");
            var src = program.getVertex("f_" + address);
            if (f.has("references")) {
                for (var record : f.getAsJsonArray("references")) {
                    var r = record.getAsJsonObject();
                    var dst = program.getVertex("f_" + text(r, "to"));
                    if (dst == null) continue;
                    var e = program.addEdge(src, dst);
                    e.setEdgeType(text(r, "kind"));
                    e.setAttribute("at", text(r, "at"));
                    e.setAttribute("to", text(r, "to"));
                }
            }
            if (!f.has("blocks") || f.getAsJsonArray("blocks").size() == 0) continue;
            var flow = graph();
            var blocks = f.getAsJsonArray("blocks");
            for (var block : blocks) {
                var b = block.getAsJsonObject();
                String start = text(b, "start");
                var v = flow.addVertex("b_" + start, start);
                v.setVertexType("Block");
                v.setAttribute("address", start);
                v.setAttribute("end", text(b, "end"));
                v.setAttribute("entry", Boolean.toString(start.equals(address)));
            }
            for (var block : blocks) {
                var b = block.getAsJsonObject();
                var from = flow.getVertex("b_" + text(b, "start"));
                int index = 0;
                for (var next : b.getAsJsonArray("next")) {
                    var e = flow.addEdge(from, flow.getVertex("b_" + next.getAsString()));
                    e.setEdgeType("next");
                    e.setAttribute("to", next.getAsString());
                    e.setAttribute("successor_index", Integer.toString(index++));
                }
            }
            export(flow, address);
        }
        export(program, "program");
    }
}
