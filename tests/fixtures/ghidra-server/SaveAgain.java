// Test only: save one more revision of a program on the throwaway Ghidra Server, with a comment on one function.
//@category SPT

import ghidra.app.util.headless.HeadlessScript;
import ghidra.framework.client.ClientUtil;
import ghidra.framework.client.PasswordClientAuthenticator;
import ghidra.framework.client.RepositoryAdapter;
import ghidra.framework.data.DefaultCheckinHandler;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.project.DefaultProjectManager;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

public class SaveAgain extends HeadlessScript {
    static final class Manager extends DefaultProjectManager {
        Manager() { super(); }
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        String host = args[0], repository = args[1], path = args[2], function = args[3];
        ClientUtil.setClientAuthenticator(new PasswordClientAuthenticator(System.getenv("SEED_USER"),
                System.getenv("SEED_PASSWORD")));
        RepositoryAdapter remote = ClientUtil.getRepositoryServer(host, 13100, true).getRepository(repository);
        remote.connect();
        Project shared = new Manager().createProject(new ProjectLocator("/tmp", "save-again"), remote, false);
        DomainFile file = shared.getProjectData().getFile(path);
        if (!file.checkout(true, monitor)) {
            throw new IllegalStateException("no checkout");
        }
        Program program = (Program) file.getDomainObject(this, false, false, monitor);
        int transaction = program.startTransaction("note");
        for (Function candidate : program.getFunctionManager().getFunctions(true)) {
            if (candidate.getName().equals(function)) {
                candidate.setComment("Saved while it was open");
            }
        }
        program.endTransaction(transaction, true);
        file.save(monitor);
        program.release(this);
        file.checkin(new DefaultCheckinHandler("note", false, false), monitor);
        println("saved revision " + file.getLatestVersion());
        shared.close();
    }
}
