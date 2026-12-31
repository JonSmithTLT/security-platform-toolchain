// Copy one program into the open local project: a saved revision from a Ghidra Server, a program
// of another local project, or one that Ghidra packed into a .gzf file. It reads the server and never checks a file out. The other project is the
// reader's own copy of the user's. The reader supplies one properties file, and for a server the login
// in two environment variables; see commands/ghidra_reader/verbose_export.py.
//@category SPT

import ghidra.app.util.headless.HeadlessScript;
import ghidra.framework.client.ClientUtil;
import ghidra.framework.client.PasswordClientAuthenticator;
import ghidra.framework.client.RepositoryAdapter;
import ghidra.framework.client.RepositoryNotFoundException;
import ghidra.framework.client.RepositoryServerAdapter;
import ghidra.framework.data.DefaultProjectData;
import ghidra.framework.model.DomainFile;
import ghidra.framework.model.DomainFolder;
import ghidra.framework.model.ProjectData;
import ghidra.framework.model.ProjectLocator;
import ghidra.framework.protocol.ghidra.GhidraURL;
import ghidra.framework.protocol.ghidra.GhidraURLConnection;
import ghidra.framework.remote.RMIServerPortFactory;
import ghidra.framework.remote.RepositoryItem;
import ghidra.framework.store.Version;
import ghidra.framework.store.local.ItemSerializer;
import ghidra.util.InvalidNameException;
import ghidra.util.exception.UserAccessException;
import ghidra.util.task.TaskMonitorAdapter;

import com.google.gson.Gson;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.cert.CertificateException;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.security.auth.login.LoginException;

public class SptCopyProgram extends HeadlessScript {
    /** One fixed code for the reader. Its text never holds an address, an account or a server message. */
    static final class Refused extends Exception {
        Refused(String code) { super(code); }
    }

    @Override
    protected void run() throws Exception {
        Properties config = new Properties();
        try (InputStream in = Files.newInputStream(Path.of(getScriptArgs()[0]))) {
            config.load(in);
        }
        String outcome;
        try {
            if (config.containsKey("packed")) {
                unpack(config);
            } else if (config.containsKey("project")) {
                copyFromProject(config);
            } else {
                copyFromServer(config);
            }
            outcome = "copied";
        } catch (Refused refused) {
            outcome = "refused " + refused.getMessage();
        } catch (Exception error) {
            printerr("Copy failed: " + error);
            outcome = "failed " + error.getClass().getName();
        }
        Files.writeString(Path.of(config.getProperty("status")), outcome + "\n", StandardCharsets.UTF_8);
    }

    void copyFromServer(Properties config) throws Exception {
        String host = config.getProperty("host");
        int port = Integer.parseInt(config.getProperty("port"));
        String name = config.getProperty("repository");
        String path = config.getProperty("path");
        int revision = Integer.parseInt(config.getProperty("revision"));
        String folder = path.substring(0, Math.max(1, path.lastIndexOf('/')));
        String file = path.substring(path.lastIndexOf('/') + 1);

        ClientUtil.setClientAuthenticator(new PasswordClientAuthenticator(
                System.getenv("SPT_COPY_USER"), System.getenv("SPT_COPY_PASSWORD")));
        RepositoryServerAdapter server = ClientUtil.getRepositoryServer(host, port, true);
        if (server == null || !server.isConnected()) {
            throw new Refused(reason(server == null ? null : server.getLastConnectError(), host, port));
        }
        RepositoryAdapter repository = server.getRepository(name);
        try {
            repository.connect();
        } catch (RepositoryNotFoundException | UserAccessException error) {
            throw new Refused("REPOSITORY_NOT_FOUND");
        }
        RepositoryItem item = repository.getItem(folder, file);
        if (item == null) {
            throw new Refused("PATH_NOT_FOUND");
        }
        if (!"Program".equals(item.getContentType())) {
            throw new Refused("NOT_A_PROGRAM");
        }
        boolean saved = false;
        for (Version version : repository.getVersions(folder, file)) {
            saved |= version.getVersion() == revision;
        }
        if (!saved) {
            throw new Refused("REVISION_NOT_FOUND");
        }

        GhidraURLConnection connection = new GhidraURLConnection(GhidraURL.makeURL(host, port, name));
        connection.setReadOnly(true);
        ProjectData remote = connection.getProjectData();
        if (remote == null) {
            throw new Refused("CONNECTION_FAILED");
        }
        try {
            DomainFile source = remote.getFile(path);
            if (source == null) {
                // The file was there a moment ago. Ghidra gives null when the connection is lost.
                throw new Refused("CONNECTION_FAILED");
            }
            copy(source, revision, file, config);
        } finally {
            remote.close();
        }
    }

    /** Copy the program as the project shows it: what was saved last, also in a file that is checked out. */
    void copyFromProject(Properties config) throws Exception {
        String path = config.getProperty("path");
        DefaultProjectData other = new DefaultProjectData(
                new ProjectLocator(config.getProperty("folder"), config.getProperty("project")), false, false);
        try {
            List<String> programs = new ArrayList<>();
            list(other.getRootFolder(), programs);
            programs.sort(null);
            if (path.isEmpty() && programs.size() == 1) {
                path = programs.get(0);
            }
            Files.writeString(Path.of(config.getProperty("programs")), new Gson().toJson(Map.of(
                    "path", path, "count", programs.size(), "first", programs.subList(0, Math.min(20, programs.size())))));
            if (path.isEmpty()) {
                throw new Refused("NO_PATH");
            }
            if (!programs.contains(path)) {
                throw new Refused("PATH_NOT_FOUND");
            }
            DomainFile source = other.getFile(path);
            copy(source, DomainFile.DEFAULT_VERSION, source.getName(), config);
        } finally {
            other.close();
        }
    }

    /** Put the program of a packed file into the project, as it was saved. */
    void unpack(Properties config) throws Exception {
        File packed = new File(config.getProperty("packed"));
        try (InputStream in = new FileInputStream(packed)) {
            if (!ItemSerializer.isPackedFile(in)) {
                throw new Refused("NOT_A_PROGRAM");
            }
        }
        DomainFolder target = state.getProject().getProjectData().getRootFolder();
        String name = config.getProperty("name");
        DomainFile file;
        try {
            file = target.createFile(name, packed, monitor);
        } catch (InvalidNameException | IllegalArgumentException error) {
            // A file can have a name that Ghidra does not take. The caller knows it.
            file = target.createFile("program", packed, monitor);
        }
        if (!"Program".equals(file.getContentType())) {
            throw new Refused("NOT_A_PROGRAM");
        }
    }

    /** The paths of the programs. A link is none of them: it can lead to a server or to another project. */
    static void list(DomainFolder folder, List<String> programs) {
        for (DomainFile file : folder.getFiles()) {
            if (!file.isLink() && "Program".equals(file.getContentType())) {
                programs.add(file.getPathname());
            }
        }
        for (DomainFolder child : folder.getFolders()) {
            if (!child.isLinked()) {
                list(child, programs);
            }
        }
    }

    void copy(DomainFile source, int revision, String name, Properties config) throws Exception {
        Path step = Path.of(config.getProperty("step"));
        Blocks blocks = new Blocks();
        ScheduledExecutorService clock = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread thread = new Thread(r, "spt-copy-clock");
            thread.setDaemon(true);
            return thread;
        });
        clock.scheduleAtFixedRate(() -> tell(step, "copy", blocks), 0,
                Long.parseLong(config.getProperty("heartbeat_ms")), TimeUnit.MILLISECONDS);
        DomainFolder target = state.getProject().getProjectData().getRootFolder();
        DomainFile copy;
        try {
            copy = revision == DomainFile.DEFAULT_VERSION ? source.copyTo(target, blocks)
                    : source.copyVersionTo(revision, target, blocks);
        } finally {
            clock.shutdownNow();
            clock.awaitTermination(30, TimeUnit.SECONDS);
        }
        tell(step, "save", null);
        if (copy == null) {
            throw new Refused("CONNECTION_FAILED");
        }
        if (!name.equals(copy.getName())) {
            // The copy of a revision has its number behind the name.
            copy.setName(name);
        }
    }

    /** The blocks of the program's database that have arrived. */
    static final class Blocks extends TaskMonitorAdapter {
        volatile long done;
        volatile long total;

        Blocks() { super(true); }

        @Override public void initialize(long value) { total = value; done = 0; }
        @Override public void setMaximum(long value) { total = value; }
        @Override public long getMaximum() { return total; }
        @Override public void setProgress(long value) { done = value; }
        @Override public long getProgress() { return done; }
        @Override public synchronized void incrementProgress(long amount) { done += amount; }
    }

    /** Say which step the copy is at, for the progress that the reader shows. */
    static void tell(Path step, String name, Blocks blocks) {
        try {
            Path temporary = step.resolveSibling(step.getFileName() + ".tmp");
            Files.writeString(temporary, blocks == null || blocks.total <= 0 ? "{\"step\":\"" + name + "\"}\n"
                    : "{\"step\":\"" + name + "\",\"done\":" + Math.min(blocks.done, blocks.total)
                            + ",\"total\":" + blocks.total + "}\n");
            Files.move(temporary, step, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (Exception ignored) {
            // A missed progress update must never stop the copy.
        }
    }

    static String reason(Throwable error, String host, int port) {
        if (error == null) {
            // Ghidra keeps no error of a failed TLS handshake, so do one more to learn why.
            int tls = new RMIServerPortFactory(port).getRMISSLPort();
            try (SSLSocket socket = (SSLSocket) SSLContext.getDefault().getSocketFactory().createSocket(host, tls)) {
                socket.setSoTimeout(30_000);
                // As Ghidra does. Without it, a certificate for another name would pass here.
                SSLParameters parameters = socket.getSSLParameters();
                parameters.setEndpointIdentificationAlgorithm("HTTPS");
                socket.setSSLParameters(parameters);
                socket.startHandshake();
            } catch (Exception handshake) {
                error = handshake;
            }
        }
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof LoginException) {
                return "LOGIN_REFUSED";
            }
            if (cause instanceof CertificateException) {
                return "CERTIFICATE_NOT_TRUSTED";
            }
            if (cause instanceof UnknownHostException || cause instanceof java.rmi.UnknownHostException) {
                return "SERVER_NOT_FOUND";
            }
            if (String.valueOf(cause.getMessage()).startsWith("Incompatible Ghidra Server")) {
                return "SERVER_VERSION_UNSUPPORTED";
            }
        }
        return "CONNECTION_FAILED";
    }
}
