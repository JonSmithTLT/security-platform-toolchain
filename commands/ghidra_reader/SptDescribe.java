// Report the active import to the private scratch file selected by the reader.
//@category SPT

import ghidra.app.util.headless.HeadlessScript;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;

public class SptDescribe extends HeadlessScript {
    @Override
    protected void run() throws Exception {
        // Append so a second program cannot silently replace the first result.
        // The last line says whether Ghidra stopped its analysis at the time limit.
        Files.write(Path.of(getScriptArgs()[0]), List.of(
            currentProgram.getName(),
            String.valueOf(currentProgram.getExecutableSHA256()),
            currentProgram.getLanguage().getProcessor().toString(),
            Integer.toString(currentProgram.getFunctionManager().getFunctionCount()),
            Boolean.toString(analysisTimeoutOccurred())
        ), StandardCharsets.UTF_8, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
    }
}
