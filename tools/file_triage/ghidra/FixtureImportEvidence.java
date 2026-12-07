// Reports only the known fixture's external symbol; does not execute it.
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.SymbolIterator;

public class FixtureImportEvidence extends GhidraScript {
    @Override
    protected void run() throws Exception {
        boolean present = false;
        SymbolIterator symbols = currentProgram.getSymbolTable().getExternalSymbols();
        while (symbols.hasNext()) {
            monitor.checkCancelled();
            if (symbols.next().getName().equals("GetTickCount")) {
                present = true;
                break;
            }
        }
        Files.writeString(Path.of(getScriptArgs()[0]),
            "SENTINEL_EVIDENCE:" + (present ? "present" : "absent"), StandardCharsets.UTF_8);
    }
}
