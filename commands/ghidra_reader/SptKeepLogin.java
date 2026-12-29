// Build step. The server part of the MCP extension sets the account's password again, to the same one, after each
// sign-in to a Ghidra Server, so that the first password of a new account does not end after a day. That is a write
// to the server, and SPT promises only to read. This writes a copy of that one class whose method does nothing. The
// reader's folder of classes comes before the extension's jar, which stays as it was downloaded.
//
// Usage: java SptKeepLogin.java EXTENSION.jar FOLDER

import java.io.InputStream;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.ClassTransform;
import java.lang.classfile.CodeModel;
import java.lang.classfile.MethodModel;
import java.lang.classfile.instruction.InvokeDynamicInstruction;
import java.lang.classfile.instruction.InvokeInstruction;
import java.lang.constant.DirectMethodHandleDesc;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;

public class SptKeepLogin {
    static final String CLASS = "com/xebyte/headless/GhidraServerManager.class";
    static final String METHOD = "keepPasswordFromExpiring";

    public static void main(String[] args) throws Exception {
        byte[] changed = null;
        List<String> writers = new ArrayList<>();
        try (JarFile jar = new JarFile(args[0])) {
            for (JarEntry entry : (Iterable<JarEntry>) jar.stream()::iterator) {
                if (!entry.getName().endsWith(".class")) {
                    continue;
                }
                byte[] bytes;
                try (InputStream in = jar.getInputStream(entry)) {
                    bytes = in.readAllBytes();
                }
                if (entry.getName().equals(CLASS)) {
                    bytes = changed = withoutWrite(bytes);
                }
                if (setsPassword(bytes)) {
                    writers.add(entry.getName());
                }
            }
        }
        // Another version of the extension can do this in another place. Then this file needs a new look.
        if (changed == null || !writers.isEmpty()) {
            throw new IllegalStateException(changed == null ? "the extension has no " + CLASS
                    : "the extension still sets a password on the server in " + writers);
        }
        Path file = Path.of(args[1]).resolve(CLASS);
        Files.createDirectories(file.getParent());
        Files.write(file, changed);
    }

    static byte[] withoutWrite(byte[] bytes) {
        ClassFile format = ClassFile.of();
        ClassModel model = format.parse(bytes);
        long found = model.methods().stream().filter(SptKeepLogin::isWrite).count();
        if (found != 1) {
            throw new IllegalStateException(CLASS + " has " + found + " methods " + METHOD + "(), not one");
        }
        return format.transformClass(model, ClassTransform.transformingMethods(SptKeepLogin::isWrite,
                (method, element) -> {
                    if (element instanceof CodeModel) {
                        method.withCode(code -> code.return_());
                    } else {
                        method.with(element);
                    }
                }));
    }

    static boolean isWrite(MethodModel method) {
        return method.methodName().equalsString(METHOD) && method.methodType().equalsString("()V");
    }

    /** Whether the class can set a password on a server, by a call or a method reference to one of Ghidra's ways. */
    static boolean setsPassword(byte[] bytes) {
        return ClassFile.of().parse(bytes).methods().stream()
                .flatMap(method -> method.code().stream())
                .flatMap(CodeModel::elementStream)
                .anyMatch(element -> switch (element) {
                    case InvokeInstruction call -> setsPassword(call.owner().asInternalName(), call.name().stringValue());
                    case InvokeDynamicInstruction call -> call.bootstrapArgs().stream()
                            .anyMatch(argument -> argument instanceof DirectMethodHandleDesc method
                                    && setsPassword(method.owner().descriptorString().substring(1), method.methodName()));
                    default -> false;
                });
    }

    static boolean setsPassword(String owner, String method) {
        return owner.startsWith("ghidra/framework/") && (method.equals("setPassword") || method.equals("changePassword"));
    }
}
