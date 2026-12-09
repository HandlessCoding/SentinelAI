// Reports only tracked external symbols; never executes the fixture.
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.Set;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.SymbolIterator;

public class FixtureImportEvidence extends GhidraScript {
    @Override
    protected void run() throws Exception {
        Set<String> observed = new HashSet<>();
        SymbolIterator symbols = currentProgram.getSymbolTable().getExternalSymbols();
        while (symbols.hasNext()) {
            monitor.checkCancelled();
            String name = symbols.next().getName();
            if (name.equals("GetTickCount") || name.equals("GetCurrentProcessId")) {
                observed.add(name);
            }
        }
        monitor.checkCancelled();
        StringBuilder evidence = new StringBuilder();
        for (String name : new String[] {"GetTickCount", "GetCurrentProcessId"}) {
            evidence.append(name).append('=').append(observed.contains(name)).append('\n');
        }
        Files.writeString(Path.of(getScriptArgs()[0]), evidence.toString(), StandardCharsets.UTF_8);
    }
}
