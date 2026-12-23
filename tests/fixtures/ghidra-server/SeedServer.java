// Test only: fill a throwaway Ghidra Server. Add every program of the open local project to a new
// repository, then save a second revision of one of them with a comment on one function.
//@category SPT

import ghidra.app.util.headless.HeadlessScript;
import ghidra.framework.client.ClientUtil;
import ghidra.framework.client.PasswordClientAuthenticator;
import ghidra.framework.client.RepositoryAdapter;
import ghidra.framework.client.RepositoryServerAdapter;
import ghidra.framework.data.DefaultCheckinHandler;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.Project;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.project.DefaultProjectManager;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;

public class SeedServer extends HeadlessScript {
    static final class Manager extends DefaultProjectManager {
        Manager() { super(); }
    }

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        String host = args[0], repository = args[1], revised = args[2], function = args[3];
        // The server takes the name of Java's user, as it does by default.
        ClientUtil.setClientAuthenticator(new PasswordClientAuthenticator(System.getenv("SEED_USER"),
                System.getenv("SEED_PASSWORD")));
        RepositoryServerAdapter server = ClientUtil.getRepositoryServer(host, 13100, true);
        RepositoryAdapter remote = server.createRepository(repository);
        remote.connect();
        Project shared = new Manager().createProject(new ProjectLocator("/tmp", "seed-shared"),
                remote, false);
        DomainFolder target = shared.getProjectData().getRootFolder().createFolder("products").createFolder("v1");
        for (DomainFile file : state.getProject().getProjectData().getRootFolder().getFiles()) {
            DomainFile copy = file.copyTo(target, monitor);
            copy.addToVersionControl("seed", false, monitor);
        }
        DomainFile file = target.getFile(revised);
        if (!file.checkout(true, monitor)) {
            throw new IllegalStateException("no checkout");
        }
        Program program = (Program) file.getDomainObject(this, false, false, monitor);
        int transaction = program.startTransaction("note");
        for (Function candidate : program.getFunctionManager().getFunctions(true)) {
            if (candidate.getName().equals(function)) {
                candidate.setComment("Reviewed on the server");
            }
        }
        program.endTransaction(transaction, true);
        file.save(monitor);
        program.release(this);
        file.checkin(new DefaultCheckinHandler("note", false, false), monitor);
        shared.close();
        println("seeded " + target.getPathname());
    }
}
