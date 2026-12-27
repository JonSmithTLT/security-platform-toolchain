import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import ghidra.GhidraApplicationLayout;
import ghidra.app.services.DataTypeReferenceFinder;
import ghidra.app.services.FieldMatcher;
import ghidra.base.project.GhidraProject;
import ghidra.framework.Application;
import ghidra.framework.HeadlessGhidraApplicationConfiguration;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Program;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.task.TaskMonitor;

/**
 * Check that the bridge gets SPT's search for the users of a type, and that this one gives one result at a time.
 *
 * Run it in the reader image with the class path of the server: CheckTypeFinder FOLDER PROJECT /PROGRAM /TYPE FIELD.
 * It prints the first two searches that Ghidra has, if two results came at once, and the functions. Each result takes
 * 50 ms here, so that Ghidra's own search shows that the check can find the fault.
 */
public class CheckTypeFinder {
	public static void main(String[] args) throws Exception {
		Application.initializeApplication(new GhidraApplicationLayout(), new HeadlessGhidraApplicationConfiguration());
		List<DataTypeReferenceFinder> finders = ClassSearcher.getInstances(DataTypeReferenceFinder.class);
		GhidraProject project = GhidraProject.openProject(args[0], args[1]);
		try {
			Program program = project.openProgram("/", args[2].substring(1), true);
			DataType type = program.getDataTypeManager().getDataType(args[3]);
			for (DataTypeReferenceFinder finder : finders) {
				AtomicInteger inside = new AtomicInteger();
				AtomicBoolean together = new AtomicBoolean();
				Set<String> functions = java.util.Collections.synchronizedSet(new TreeSet<>());
				finder.findReferences(program, new FieldMatcher(type, args[4]), reference -> {
					if (inside.incrementAndGet() > 1) {
						together.set(true);
					}
					functions.add(reference.getFunction().getName());
					try {
						Thread.sleep(50);
					}
					catch (InterruptedException e) {
						Thread.currentThread().interrupt();
					}
					inside.decrementAndGet();
				}, TaskMonitor.DUMMY);
				System.out.println("RESULT " + finder.getClass().getSimpleName() + " " +
					(together.get() ? "together" : "one-at-a-time") + " " + String.join(",", functions));
			}
			project.close(program);
		}
		finally {
			project.close();
		}
	}
}
