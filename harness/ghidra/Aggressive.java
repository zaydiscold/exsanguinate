// Turns on Ghidra's optional analyser that looks for code in gaps; run before analysis.
import ghidra.app.script.GhidraScript;
public class Aggressive extends GhidraScript {
  public void run() throws Exception {
    for (String k : getCurrentAnalysisOptionsAndValues(currentProgram).keySet())
      if (k.startsWith("Aggressive Instruction Finder")) println("OPTION " + k);
    setAnalysisOption(currentProgram, "Aggressive Instruction Finder", "true");
    println("NOW " + getCurrentAnalysisOptionsAndValues(currentProgram).get("Aggressive Instruction Finder"));
  }
}
