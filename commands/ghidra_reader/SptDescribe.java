// Report the active import to the private scratch file selected by the reader.
//@category SPT

import ghidra.app.script.GhidraScript;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;

public class SptDescribe extends GhidraScript {
    @Override
    protected void run() throws Exception {
        // Append so a second program cannot silently replace the first result.
        Files.write(Path.of(getScriptArgs()[0]), List.of(
            currentProgram.getName(),
            currentProgram.getExecutableSHA256(),
            currentProgram.getLanguage().getProcessor().toString(),
            Integer.toString(currentProgram.getFunctionManager().getFunctionCount())
        ), StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }
}
